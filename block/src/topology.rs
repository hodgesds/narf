// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device-reported I/O topology: the parts of Linux `struct queue_limits`
//! (include/linux/blkdev.h) that describe the medium rather than bound a
//! submission. [`crate::QueueLimits`] carries what a submitter must respect;
//! [`BlockTopology`] carries what userspace reads from
//! `/sys/block/<disk>/queue/` (lsblk `PHY-SEC`/`MIN-IO`/`OPT-IO`/`ROTA`/
//! `DISC-*`, mkfs stripe alignment, partitioners) and from a partition's
//! `start` / `alignment_offset` / `discard_alignment`.
//!
//! A driver reports what its device's identify data says
//! ([`crate::BlockDeviceSync::topology`]); fields it cannot know keep the
//! defaults Linux's `blk_validate_limits` (block/blk-settings.c) derives for
//! a driver that sets nothing. Wrappers forward the topology of what they
//! wrap: a partition window adds its start ([`BlockTopology::windowed`]),
//! and a device stacked on another (dm-crypt) inherits the stacked limits
//! ([`BlockTopology::stacked`], Linux `blk_stack_limits`).

/// The largest logical block a disk may have, and the largest block size a
/// filesystem may set on one (`BLK_MAX_BLOCK_SIZE`).
pub const MAX_BLOCK_SIZE: u32 = 64 * 1024;

/// `blk_validate_block_size`: a power of two from 512 bytes to
/// [`MAX_BLOCK_SIZE`].
pub const fn is_valid_block_size(size: u32) -> bool {
    size >= 512 && size <= MAX_BLOCK_SIZE && size.is_power_of_two()
}

/// Medium topology and feature flags of a block device.
///
/// Byte quantities are bytes; `*_sectors` are 512-byte sectors, as in
/// Linux `queue_limits`. Zero means "not reported" wherever the field
/// documents a derived default.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockTopology {
    /// Smallest unit the medium writes without read-modify-write
    /// (`physical_block_size`): ATA IDENTIFY word 106, NVMe NPWG capped by
    /// the atomic write unit. 0 = the logical block size.
    pub physical_block_size: u32,
    /// Preferred minimum I/O (`io_min`). 0 = the physical block size.
    pub io_min: u32,
    /// Optimal I/O size (`io_opt`): NVMe NOWS, a RAID stripe width.
    /// 0 = not reported.
    pub io_opt: u32,
    /// Bytes from LBA 0 to the first naturally aligned physical block of
    /// the whole device (`alignment_offset`; ATA IDENTIFY word 209).
    pub alignment_offset: u32,
    /// The medium rotates (`BLK_FEAT_ROTATIONAL`): an ATA disk whose
    /// IDENTIFY word 217 is not 1, a virtio disk (whose host never says).
    pub rotational: bool,
    /// Completion timing feeds the entropy pool by default
    /// (`BLK_FEAT_ADD_RANDOM`): Linux `sd` sets it for a rotating disk
    /// (`sd_read_block_characteristics`); NVMe and virtio-blk never do.
    /// The queue's `add_random` knob starts from it.
    pub add_random: bool,
    /// Data must not change while it is written (`BLK_FEAT_STABLE_WRITES`): a
    /// device that checksums or compresses it. The queue's `stable_writes`
    /// knob starts from it.
    pub stable_writes: bool,
    /// Largest single discard the device accepts, in 512-byte sectors
    /// (`max_hw_discard_sectors`). 0 = not reported; meaningful only
    /// when the device's `supports_trim()` is true.
    pub max_discard_sectors: u32,
    /// Discard granularity in bytes (`discard_granularity`). 0 = the
    /// physical block size, as `blk_validate_limits` sets it.
    pub discard_granularity: u32,
    /// Largest hardware WRITE ZEROES the device takes, in 512-byte
    /// sectors (`max_write_zeroes_sectors`). 0 = none: the block layer
    /// emulates zeroing with ordinary writes.
    pub max_write_zeroes_sectors: u32,
    /// Largest transfer the device takes in one command, in 512-byte
    /// sectors (`max_hw_sectors`), for a device without a
    /// [`crate::BlockQueue`] (whose `QueueLimits` say it otherwise).
    /// 0 = bounded only by the synchronous interface (`u16::MAX`
    /// logical blocks per call).
    pub max_hw_sectors: u32,
    /// Removable medium (`GENHD_FL_REMOVABLE`): SD/MMC slots, USB sticks
    /// that report RMB.
    pub removable: bool,
    /// The disk is plugged in from outside the machine (USB, an SD card
    /// slot), whether or not its medium is removable. A filesystem does not
    /// let such a disk speak for an internal one.
    pub external: bool,
    /// For a partition window: its first sector on the whole disk, in
    /// 512-byte sectors (Linux `bd_start_sect`, the `start` attribute).
    /// 0 for a whole device.
    pub start_sector: u64,
}

impl BlockTopology {
    /// The topology of a window starting `start_lba` logical blocks of
    /// `lba_size` bytes into a device whose topology is `self`.
    pub fn windowed(self, start_lba: u64, lba_size: u32) -> Self {
        let start = start_lba.saturating_mul(u64::from(lba_size)) / 512;
        Self {
            start_sector: self.start_sector.saturating_add(start),
            ..self
        }
    }

    /// The whole-device topology of a device stacked 1:1 on the device
    /// (or partition window) whose topology is `self`: the alignment of
    /// the window becomes the stacked device's own alignment offset
    /// (Linux `blk_stack_limits` with the bottom device's start).
    pub fn stacked(self, logical_block_size: u32) -> Self {
        Self {
            alignment_offset: self.alignment_offset_at(logical_block_size, self.start_sector),
            start_sector: 0,
            ..self
        }
    }

    /// The physical block size, defaulted from the logical one.
    pub fn physical(self, logical_block_size: u32) -> u32 {
        if self.physical_block_size == 0 {
            logical_block_size
        } else {
            self.physical_block_size.max(logical_block_size)
        }
    }

    /// `io_min`, at least the physical block size (`blk_validate_limits`).
    pub fn min_io(self, logical_block_size: u32) -> u32 {
        self.io_min.max(self.physical(logical_block_size))
    }

    /// `io_opt` rounded down to the physical block size
    /// (`blk_validate_limits`).
    pub fn opt_io(self, logical_block_size: u32) -> u32 {
        let physical = self.physical(logical_block_size).max(1);
        self.io_opt - self.io_opt % physical
    }

    /// Linux `queue_limit_alignment_offset(lim, sector)`: the bytes from
    /// `sector` (512-byte units) to the next naturally aligned physical
    /// block, given the whole device's alignment offset.
    pub fn alignment_offset_at(self, logical_block_size: u32, sector: u64) -> u32 {
        let granularity = u64::from(self.min_io(logical_block_size).max(512));
        let alignment = (sector % (granularity / 512)) * 512;
        ((granularity + u64::from(self.alignment_offset) - alignment) % granularity) as u32
    }

    /// Discard granularity in bytes when the device discards:
    /// `max(discard_granularity, physical_block_size)`, Linux
    /// `blk_validate_limits`.
    pub fn discard_granularity_bytes(self, logical_block_size: u32) -> u32 {
        self.discard_granularity
            .max(self.physical(logical_block_size))
    }

    /// Linux `queue_limit_discard_alignment(lim, sector)` for a device
    /// whose own `discard_alignment` is 0: the bytes from `sector` to the
    /// next discard-granule boundary.
    pub fn discard_alignment_at(self, logical_block_size: u32, sector: u64) -> u32 {
        let granularity = u64::from(self.discard_granularity_bytes(logical_block_size)) / 512;
        if granularity == 0 {
            return 0;
        }
        let offset = sector % granularity;
        (((granularity - offset) % granularity) * 512) as u32
    }
}
