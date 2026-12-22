// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: block/blk-settings.c (blk_set_stacking_limits,
// blk_stack_limits, queue_limit_alignment_offset,
// queue_limit_discard_alignment), v6.8.
// Linux kernel credits: see LICENSES.md.

//! Stacking of the limits of the devices under a mapped device
//! (`blk_stack_limits`), over the part of `struct queue_limits` NARF
//! devices report ([`BlockTopology`]).

use crate::knobs::DeviceLimits;
use crate::registry::BlockDeviceSync;
use crate::topology::BlockTopology;

/// The stacked limits of a target or of a whole table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Logical block size in bytes.
    pub logical_block_size: u32,
    /// Physical block size in bytes.
    pub physical_block_size: u32,
    /// Minimum preferred I/O in bytes.
    pub io_min: u32,
    /// Optimal I/O in bytes (0: none).
    pub io_opt: u32,
    /// Bytes to the first naturally aligned physical block.
    pub alignment_offset: u32,
    /// The stacked devices' alignments do not line up.
    pub misaligned: bool,
    /// Largest request in sectors (0: unbounded).
    pub max_hw_sectors: u32,
    /// Largest discard in sectors (0: none stated).
    pub max_discard_sectors: u32,
    /// Discard granularity in bytes (0: none stated).
    pub discard_granularity: u32,
    /// Bytes to the first discard granule.
    pub discard_alignment: u32,
}

impl Default for Limits {
    /// `blk_set_stacking_limits`: the most permissive limits.
    fn default() -> Self {
        Self {
            logical_block_size: 512,
            physical_block_size: 512,
            io_min: 512,
            io_opt: 0,
            alignment_offset: 0,
            misaligned: false,
            max_hw_sectors: 0,
            max_discard_sectors: 0,
            discard_granularity: 0,
            discard_alignment: 0,
        }
    }
}

fn min_not_zero(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        _ => a.min(b),
    }
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// `lcm_not_zero`, saturating at what a limit can hold.
fn lcm_not_zero(a: u32, b: u32) -> u64 {
    match (a, b) {
        (0, x) | (x, 0) => u64::from(x),
        _ => u64::from(a) / gcd(a.into(), b.into()) * u64::from(b),
    }
}

/// Whether intervals of `top` and `bottom` bytes line up.
fn line_up(top: u64, bottom: u64) -> bool {
    let low = top.min(bottom);
    low == 0 || top.max(bottom) % low == 0
}

impl Limits {
    /// A device's own limits, and the sector of the whole disk its first
    /// sector is at (`get_start_sect`).
    pub fn of_device(dev: &dyn BlockDeviceSync) -> (Self, u64) {
        let hw = DeviceLimits::read(dev);
        let lbs = hw.lbs;
        (
            Self {
                logical_block_size: lbs,
                physical_block_size: hw.physical(),
                io_min: hw.topo.min_io(lbs),
                io_opt: hw.topo.opt_io(lbs),
                alignment_offset: hw.topo.alignment_offset,
                misaligned: false,
                max_hw_sectors: hw.max_hw_sectors(),
                max_discard_sectors: hw.max_hw_discard_sectors(),
                discard_granularity: hw.discard_granularity(),
                discard_alignment: 0,
            },
            hw.topo.start_sector,
        )
    }

    fn alignment_at(&self, sector: u64) -> u32 {
        let granularity = u64::from(self.physical_block_size.max(self.io_min).max(512));
        let into = (sector % (granularity / 512)) * 512;
        ((granularity + u64::from(self.alignment_offset) - into) % granularity) as u32
    }

    fn discard_alignment_at(&self, sector: u64) -> u32 {
        let granularity = u64::from(self.discard_granularity / 512);
        if self.max_discard_sectors == 0 || granularity == 0 {
            return 0;
        }
        let alignment = u64::from(self.discard_alignment / 512) % granularity;
        let into = sector % granularity;
        (((granularity + alignment - into) % granularity) * 512) as u32
    }

    /// Stack `bottom`, starting at its sector `start`, under these limits
    /// (`blk_stack_limits`). An alignment that cannot be honoured sets
    /// [`Self::misaligned`].
    pub fn stack(&mut self, bottom: &Self, start: u64) {
        self.max_hw_sectors = min_not_zero(self.max_hw_sectors, bottom.max_hw_sectors);
        self.misaligned |= bottom.misaligned;

        let alignment = bottom.alignment_at(start);
        if self.alignment_offset != alignment {
            let interval = |limits: &Self, offset: u32| {
                u64::from(limits.physical_block_size.max(limits.io_min)) + u64::from(offset)
            };
            let top = interval(self, self.alignment_offset);
            let low = interval(bottom, alignment);
            self.misaligned |= !line_up(top, low);
        }

        self.logical_block_size = self.logical_block_size.max(bottom.logical_block_size);
        self.physical_block_size = self.physical_block_size.max(bottom.physical_block_size);
        self.io_min = self.io_min.max(bottom.io_min);
        // An optimal size past 32 bits is no usable hint.
        self.io_opt = u32::try_from(lcm_not_zero(self.io_opt, bottom.io_opt)).unwrap_or(0);

        if self.physical_block_size % self.logical_block_size != 0 {
            self.physical_block_size = self.logical_block_size;
            self.misaligned = true;
        }
        if self.io_min % self.physical_block_size != 0 {
            self.io_min = self.physical_block_size;
            self.misaligned = true;
        }
        if self.io_opt % self.physical_block_size != 0 {
            self.io_opt = 0;
            self.misaligned = true;
        }
        self.alignment_offset = (lcm_not_zero(self.alignment_offset, alignment)
            % u64::from(self.physical_block_size.max(self.io_min)))
            as u32;
        if self.alignment_offset % self.logical_block_size != 0 {
            self.misaligned = true;
        }
        let lbs_sectors = (self.logical_block_size / 512).max(1);
        if self.max_hw_sectors != 0 {
            self.max_hw_sectors =
                (self.max_hw_sectors - self.max_hw_sectors % lbs_sectors).max(lbs_sectors);
        }

        if bottom.discard_granularity != 0 {
            let alignment = bottom.discard_alignment_at(start);
            self.max_discard_sectors =
                min_not_zero(self.max_discard_sectors, bottom.max_discard_sectors);
            self.discard_granularity = self.discard_granularity.max(bottom.discard_granularity);
            self.discard_alignment = (lcm_not_zero(self.discard_alignment, alignment)
                % u64::from(self.discard_granularity)) as u32;
        }
    }

    /// `blk_limits_io_min`.
    pub fn set_io_min(&mut self, min: u32) {
        self.io_min = min
            .max(self.logical_block_size)
            .max(self.physical_block_size);
    }

    /// The limits as a whole device's topology.
    pub fn topology(&self, rotational: bool) -> BlockTopology {
        BlockTopology {
            physical_block_size: self.physical_block_size,
            io_min: self.io_min,
            io_opt: self.io_opt,
            alignment_offset: self.alignment_offset,
            rotational,
            max_discard_sectors: self.max_discard_sectors,
            discard_granularity: self.discard_granularity,
            max_hw_sectors: self.max_hw_sectors,
            ..BlockTopology::default()
        }
    }
}
