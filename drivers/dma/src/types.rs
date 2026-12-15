// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): include/linux/dmaengine.h.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/include/linux/dmaengine.h
// Linux kernel credits: see LICENSES.md.

//! Vocabulary shared by providers and clients: cookies, status,
//! capabilities, directions, bus widths and the slave
//! configuration (Linux `dmaengine.h`).

use alloc::vec::Vec;

/// A transaction cookie (Linux `dma_cookie_t`). Positive and
/// monotonically increasing per channel; values below
/// [`Cookie::MIN`] are never handed out. Ordering between two
/// cookies of one channel follows [`Cookie::is_after`], which
/// survives wrap-around the way `dma_async_is_complete` does.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Cookie(pub(crate) i32);

impl Cookie {
    /// Linux `DMA_MIN_COOKIE`.
    pub const MIN: Cookie = Cookie(1);

    /// The raw value, for logs.
    pub const fn raw(self) -> i32 {
        self.0
    }

    /// The cookie after this one, wrapping back to [`Cookie::MIN`]
    /// instead of going negative (Linux `dma_cookie_assign`).
    pub(crate) fn next(self) -> Cookie {
        if self.0 == i32::MAX {
            Cookie::MIN
        } else {
            Cookie(self.0 + 1)
        }
    }

    /// Whether `self` was assigned after `other` on the same
    /// channel, tolerant of wrap-around from `i32::MAX` back to
    /// [`Cookie::MIN`] (Linux `dma_async_is_complete` handles the
    /// same wrap).
    pub fn is_after(self, other: Cookie) -> bool {
        // Cookies live in 1..=i32::MAX and wrap from MAX to MIN, so
        // distance is taken modulo that range; a cookie less than half
        // the range ahead is newer.
        const SPAN: i64 = i32::MAX as i64;
        let d = (i64::from(self.0) - i64::from(other.0)).rem_euclid(SPAN);
        d != 0 && d < SPAN / 2
    }
}

/// Transaction status (Linux `enum dma_status`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaStatus {
    /// Finished, successfully.
    Complete,
    /// Submitted and not finished (queued, issued or running).
    InProgress,
    /// The channel is paused with this transaction outstanding.
    Paused,
    /// Finished with an error, or aborted by `terminate_all`.
    Error,
}

/// What `tx_status` reports (Linux `struct dma_tx_state` plus the
/// returned `dma_status`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TxState {
    /// The asked-for cookie's status.
    pub status: DmaStatus,
    /// Last cookie the channel completed.
    pub last: Cookie,
    /// Last cookie the channel handed out.
    pub used: Cookie,
    /// Bytes not yet transferred for the asked-for cookie, when
    /// the provider can tell (0 once complete).
    pub residue: u64,
}

/// Transaction types a device can do (Linux `enum
/// dma_transaction_type` as a mask, `dma_cap_mask_t`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Caps(u32);

impl Caps {
    /// No capability.
    pub const NONE: Caps = Caps(0);
    /// Memory to memory copy (`DMA_MEMCPY`).
    pub const MEMCPY: Caps = Caps(1 << 0);
    /// Fill memory with a byte value (`DMA_MEMSET`).
    pub const MEMSET: Caps = Caps(1 << 1);
    /// Peripheral transfers against a slave configuration
    /// (`DMA_SLAVE`).
    pub const SLAVE: Caps = Caps(1 << 2);
    /// Cyclic (ring) peripheral transfers (`DMA_CYCLIC`).
    pub const CYCLIC: Caps = Caps(1 << 3);
    /// Channels are only ever handed out exclusively, never shared
    /// for opportunistic memcpy offload (`DMA_PRIVATE`).
    pub const PRIVATE: Caps = Caps(1 << 4);

    /// Raw bits.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Union.
    pub const fn union(self, other: Caps) -> Caps {
        Caps(self.0 | other.0)
    }

    /// Every bit of `other` is set in `self`
    /// (`__dma_device_satisfies_mask`).
    pub const fn contains(self, other: Caps) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for Caps {
    type Output = Caps;
    fn bitor(self, rhs: Caps) -> Caps {
        self.union(rhs)
    }
}

/// Transfer direction (Linux `enum dma_transfer_direction`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Memory to memory.
    MemToMem,
    /// Memory to a peripheral FIFO.
    MemToDev,
    /// A peripheral FIFO to memory.
    DevToMem,
    /// Peripheral to peripheral.
    DevToDev,
}

impl Direction {
    const fn bit(self) -> u8 {
        match self {
            Direction::MemToMem => 1 << 0,
            Direction::MemToDev => 1 << 1,
            Direction::DevToMem => 1 << 2,
            Direction::DevToDev => 1 << 3,
        }
    }
}

/// Directions a device supports (`dma_device.directions`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Directions(u8);

impl Directions {
    /// Builds the mask from a list.
    pub const fn of(list: &[Direction]) -> Directions {
        let mut bits = 0u8;
        let mut i = 0;
        while i < list.len() {
            bits |= list[i].bit();
            i += 1;
        }
        Directions(bits)
    }

    /// Whether `dir` is in the mask.
    pub const fn has(self, dir: Direction) -> bool {
        self.0 & dir.bit() != 0
    }
}

/// Peripheral register width (Linux `enum dma_slave_buswidth`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum BusWidth {
    /// Not specified; the provider picks.
    #[default]
    Undefined,
    /// 1 byte.
    B1,
    /// 2 bytes.
    B2,
    /// 4 bytes.
    B4,
    /// 8 bytes.
    B8,
    /// 16 bytes.
    B16,
    /// 32 bytes.
    B32,
    /// 64 bytes.
    B64,
}

impl BusWidth {
    /// Width in bytes, 0 for [`BusWidth::Undefined`].
    pub const fn bytes(self) -> u32 {
        match self {
            BusWidth::Undefined => 0,
            BusWidth::B1 => 1,
            BusWidth::B2 => 2,
            BusWidth::B4 => 4,
            BusWidth::B8 => 8,
            BusWidth::B16 => 16,
            BusWidth::B32 => 32,
            BusWidth::B64 => 64,
        }
    }

    /// The bit for this width in a provider's width mask
    /// (`BIT(DMA_SLAVE_BUSWIDTH_*)`, keyed by byte count).
    pub const fn mask_bit(self) -> u128 {
        1u128 << self.bytes()
    }
}

/// Peripheral side of a slave channel (Linux `struct
/// dma_slave_config`). Set once with `Channel::config`, used by
/// every later slave or cyclic prep.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct SlaveConfig {
    /// Bus address of the peripheral's source register (DEV_TO_MEM).
    pub src_addr: u64,
    /// Bus address of the peripheral's destination register
    /// (MEM_TO_DEV).
    pub dst_addr: u64,
    /// Source register width.
    pub src_width: BusWidth,
    /// Destination register width.
    pub dst_width: BusWidth,
    /// Source burst, in words of `src_width` (0: provider default).
    pub src_maxburst: u32,
    /// Destination burst, in words of `dst_width`.
    pub dst_maxburst: u32,
}

/// One contiguous bus-address range of a scatter list
/// (`struct scatterlist` after mapping: `sg_dma_address` /
/// `sg_dma_len`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Bus address.
    pub addr: u64,
    /// Length in bytes.
    pub len: u64,
}

/// A transfer as handed to a provider's `prepare`. The core has
/// already checked it against the device's capabilities,
/// directions and segment limit, and for slave and cyclic
/// transfers resolved the channel's slave configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transfer {
    /// `device_prep_dma_memcpy`.
    Memcpy {
        /// Destination bus address.
        dst: u64,
        /// Source bus address.
        src: u64,
        /// Bytes.
        len: u64,
    },
    /// `device_prep_dma_memset` (the low byte of Linux's `int value`).
    Memset {
        /// Destination bus address.
        dst: u64,
        /// Fill byte.
        value: u8,
        /// Bytes.
        len: u64,
    },
    /// `device_prep_slave_sg`.
    SlaveSg {
        /// Memory side of the transfer.
        segments: Vec<Segment>,
        /// MemToDev or DevToMem.
        direction: Direction,
        /// The channel's configuration.
        config: SlaveConfig,
    },
    /// `device_prep_dma_cyclic`: a ring of `buf_len / period_len`
    /// periods, the callback firing at the end of each.
    Cyclic {
        /// Ring base.
        buf: u64,
        /// Ring length; a whole multiple of `period_len`.
        buf_len: u64,
        /// Period length.
        period_len: u64,
        /// MemToDev or DevToMem.
        direction: Direction,
        /// The channel's configuration.
        config: SlaveConfig,
    },
}

impl Transfer {
    /// Total bytes the transfer moves once (one lap for cyclic).
    pub fn len(&self) -> u64 {
        match self {
            Transfer::Memcpy { len, .. } | Transfer::Memset { len, .. } => *len,
            Transfer::SlaveSg { segments, .. } => segments.iter().map(|s| s.len).sum(),
            Transfer::Cyclic { buf_len, .. } => *buf_len,
        }
    }

    /// Whether the transfer moves no bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether this is a cyclic transfer (never completes on its
    /// own; only `terminate_all` ends it).
    pub fn is_cyclic(&self) -> bool {
        matches!(self, Transfer::Cyclic { .. })
    }
}

/// Errors from the DMA engine core and providers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaError {
    /// No registered channel matches the request (`-ENODEV`).
    NoChannel,
    /// The channel exists but another client holds it (`-EBUSY`).
    Busy,
    /// The device lacks the capability or direction asked for.
    Unsupported,
    /// A malformed request: zero length, a cyclic ring that is not
    /// a whole number of periods, a segment over the device limit,
    /// a slave prep without a configuration (`-EINVAL`).
    Invalid,
    /// Out of memory building descriptors (`-ENOMEM`).
    NoMemory,
    /// The provider reported a transfer failure.
    Transfer,
    /// The transaction was aborted by `terminate_all`.
    Aborted,
    /// The provider was unregistered while the channel was held.
    Gone,
    /// The devicetree request could not be resolved: no `dmas`
    /// entry by that name, or a malformed specifier.
    BadSpecifier,
}
