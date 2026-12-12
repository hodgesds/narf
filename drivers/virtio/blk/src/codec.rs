// SPDX-License-Identifier: GPL-2.0-only
// Linux sources for portions of this file:
// - drivers/virtio/virtio_pci_modern_dev.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/virtio/virtio_pci_modern_dev.c
// - drivers/block/virtio_blk.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/block/virtio_blk.c
// Modified for NARF. Attribution updated 2026-12-12.

//! Pure virtio-blk transport and request logic, shared by both builds.
//!
//! Nothing here touches hardware: every function takes the values it needs
//! (or a closure that reads them), so the host tests cover the same code the
//! module runs. Module code links no allocator and no `memcpy`, so this file
//! uses no slices it could index out of bounds, no division by a runtime
//! value and only small `Copy` values.
//!
//! * [`find_caps`]: locate the common, notify and device-configuration
//!   structures among the virtio vendor capabilities (Linux
//!   `virtio_pci_find_capability`), and [`region_ok`] / [`notify_offset`]:
//!   the bounds Linux `vp_modern_map_capability` and
//!   `vp_modern_map_vq_notify` apply before mapping them.
//! * [`negotiate`]: the feature set the module accepts.
//! * [`stable_config`] and [`geometry`]: block size, capacity and request
//!   limits from the device configuration (Linux `virtblk_read_limits`,
//!   `virtblk_update_capacity`, the `VIRTIO_BLK_F_RO` check in
//!   `virtblk_probe`).
//! * [`queue_size`], the ring offsets and [`plan`] / [`header_words`] /
//!   [`desc_words`]: one split virtqueue that carries one request at a time.

use crate::defs::{
    VIRTIO_BLK_CFG_BLK_SIZE, VIRTIO_BLK_CFG_SIZE_MAX, VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_FLUSH,
    VIRTIO_BLK_F_RO, VIRTIO_BLK_F_SIZE_MAX, VIRTIO_BLK_OUTHDR_LEN, VIRTIO_BLK_SECTOR_SHIFT,
    VIRTIO_BLK_S_OK, VIRTIO_BLK_S_UNSUPP, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
    VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1, VIRTIO_PCI_CAP_BAR, VIRTIO_PCI_CAP_COMMON_CFG,
    VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_LEN, VIRTIO_PCI_CAP_LENGTH,
    VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_CAP_OFFSET, VIRTIO_PCI_CAP_VENDOR,
    VIRTIO_PCI_NOTIFY_CAP_LEN, VIRTIO_PCI_NOTIFY_CAP_MULT, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    VIRTQ_DESC_LEN, VIRTQ_USED_ELEM_LEN,
};

const EINVAL: i32 = -22;
const EIO: i32 = -5;
const EROFS: i32 = -30;
const EOPNOTSUPP: i32 = -95;

// ── Capability discovery ────────────────────────────────────────────

/// First configuration offset a capability can occupy (the end of the
/// standard header).
pub const CFG_CAP_FIRST: u16 = 0x40;
/// Last dword of conventional configuration space.
pub const CFG_CAP_LAST: u16 = 0xFC;
/// End of conventional configuration space.
const CFG_END: u16 = 0x100;
/// Most links followed in one capability chain (Linux `PCI_FIND_CAP_TTL`).
pub const CAP_TTL: u32 = 48;
/// Standard BARs a structure may name; higher values are reserved.
const STD_BARS: u8 = 6;

/// One virtio structure capability (`struct virtio_pci_cap`, plus the
/// notify multiplier for `VIRTIO_PCI_CAP_NOTIFY_CFG`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioCap {
    /// Configuration-space offset of the capability header.
    pub pos: u16,
    /// BAR index (0..=5).
    pub bar: u8,
    /// Offset of the structure within the BAR.
    pub offset: u32,
    /// Length of the structure.
    pub length: u32,
    /// `notify_off_multiplier`; 0 for every other structure.
    pub notify_off_multiplier: u32,
}

/// The three structures a virtio-blk driver needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioCaps {
    pub common: VirtioCap,
    pub notify: VirtioCap,
    pub device: VirtioCap,
}

/// Why [`find_caps`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapError {
    /// A configuration read failed.
    Read,
    /// No capability of this `cfg_type`.
    Missing(u8),
    /// Two capabilities of this `cfg_type` whose list order could not be
    /// established, so "the first one" (VirtIO 1.2 §4.1.4) is unknown.
    Ambiguous(u8),
}

fn read_cfg<R: FnMut(u16) -> Option<u32>>(read: &mut R, off: u16) -> Result<u32, CapError> {
    read(off).ok_or(CapError::Read)
}

/// A capability link: the end of the list, or a dword-aligned offset past
/// the standard header.
fn valid_next(next: u8) -> bool {
    next == 0 || (u16::from(next) >= CFG_CAP_FIRST && next & 3 == 0)
}

/// Whether the capability chain starting at `pos` is well formed: every
/// link valid and the list ends within [`CAP_TTL`] links.
fn chain_ends<R: FnMut(u16) -> Option<u32>>(read: &mut R, pos: u16) -> Result<bool, CapError> {
    let mut node = pos;
    for _ in 0..CAP_TTL {
        let [_, next, _, _] = read_cfg(read, node)?.to_le_bytes();
        if next == 0 {
            return Ok(true);
        }
        if !valid_next(next) {
            return Ok(false);
        }
        node = u16::from(next);
    }
    Ok(false)
}

/// Whether following the links from `from` reaches `target`, i.e. `from`
/// comes first in the capability list.
fn reaches<R: FnMut(u16) -> Option<u32>>(
    read: &mut R,
    from: u16,
    target: u16,
) -> Result<bool, CapError> {
    let mut node = from;
    for _ in 0..CAP_TTL {
        let [_, next, _, _] = read_cfg(read, node)?.to_le_bytes();
        if next == 0 || !valid_next(next) {
            return Ok(false);
        }
        if u16::from(next) == target {
            return Ok(true);
        }
        node = u16::from(next);
    }
    Ok(false)
}

/// The virtio capability of `cfg_type` at `pos`, if that dword holds one.
fn candidate<R: FnMut(u16) -> Option<u32>>(
    read: &mut R,
    pos: u16,
    cfg_type: u8,
) -> Result<Option<VirtioCap>, CapError> {
    let [id, next, len, kind] = read_cfg(read, pos)?.to_le_bytes();
    let notify = cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG;
    let min_len = if notify {
        VIRTIO_PCI_NOTIFY_CAP_LEN
    } else {
        VIRTIO_PCI_CAP_LEN
    };
    if id != VIRTIO_PCI_CAP_VENDOR
        || kind != cfg_type
        || !valid_next(next)
        || len < min_len
        || pos + u16::from(len) > CFG_END
    {
        return Ok(None);
    }
    // Linux ignores structures that name a reserved BAR.
    let [bar, _, _, _] = read_cfg(read, pos + VIRTIO_PCI_CAP_BAR)?.to_le_bytes();
    if bar >= STD_BARS || !chain_ends(read, pos)? {
        return Ok(None);
    }
    let offset = read_cfg(read, pos + VIRTIO_PCI_CAP_OFFSET)?;
    let length = read_cfg(read, pos + VIRTIO_PCI_CAP_LENGTH)?;
    let notify_off_multiplier = if notify {
        read_cfg(read, pos + VIRTIO_PCI_NOTIFY_CAP_MULT)?
    } else {
        0
    };
    Ok(Some(VirtioCap {
        pos,
        bar,
        offset,
        length,
        notify_off_multiplier,
    }))
}

/// The first capability of `cfg_type` in list order.
fn find_cap<R: FnMut(u16) -> Option<u32>>(
    read: &mut R,
    cfg_type: u8,
) -> Result<VirtioCap, CapError> {
    let mut best: Option<VirtioCap> = None;
    let mut pos = CFG_CAP_FIRST;
    while pos <= CFG_CAP_LAST {
        if let Some(cap) = candidate(read, pos, cfg_type)? {
            best = match best {
                None => Some(cap),
                Some(first) => {
                    if reaches(read, first.pos, cap.pos)? {
                        Some(first)
                    } else if reaches(read, cap.pos, first.pos)? {
                        Some(cap)
                    } else {
                        return Err(CapError::Ambiguous(cfg_type));
                    }
                }
            };
        }
        pos += 4;
    }
    best.ok_or(CapError::Missing(cfg_type))
}

/// Find the common, notify and device-configuration capabilities.
///
/// `read(off)` returns the configuration dword at `off`
/// ([`CFG_CAP_FIRST`]`..=`[`CFG_CAP_LAST`]), or `None` if the read failed.
///
/// A loadable module cannot read the standard header, so it never sees the
/// Capabilities Pointer (offset 0x34) that heads the list Linux walks.
/// Instead every dword of the capability area is tested as a header: a
/// virtio capability (vendor id 0x09, the wanted `cfg_type`, a length that
/// fits, a non-reserved BAR) whose own chain of links is well formed and
/// ends. Body bytes of other capabilities that happen to look like a header
/// are not reachable from the real list, so when several candidates of one
/// type exist the one whose chain reaches all the others is the first in
/// list order, and two candidates neither of which reaches the other are
/// refused as [`CapError::Ambiguous`] rather than guessed.
pub fn find_caps<R: FnMut(u16) -> Option<u32>>(mut read: R) -> Result<VirtioCaps, CapError> {
    let common = find_cap(&mut read, VIRTIO_PCI_CAP_COMMON_CFG)?;
    let notify = find_cap(&mut read, VIRTIO_PCI_CAP_NOTIFY_CFG)?;
    let device = find_cap(&mut read, VIRTIO_PCI_CAP_DEVICE_CFG)?;
    Ok(VirtioCaps {
        common,
        notify,
        device,
    })
}

/// Whether `min_len` bytes of the structure fit both the capability's
/// length and its BAR (`bar_len` bytes), with the start aligned to `align`
/// (a power of two): Linux `vp_modern_map_capability`.
pub fn region_ok(cap: &VirtioCap, min_len: u64, align: u32, bar_len: u64) -> bool {
    let offset = u64::from(cap.offset);
    cap.length != 0
        && u64::from(cap.length) >= min_len
        && cap.offset & align.wrapping_sub(1) == 0
        && offset + min_len <= bar_len
}

/// Bytes of the structure that are inside its BAR as well as its
/// capability.
pub fn region_len(cap: &VirtioCap, bar_len: u64) -> u64 {
    u64::from(cap.length).min(bar_len.saturating_sub(u64::from(cap.offset)))
}

/// BAR offset of a queue's 16-bit notification register: the notify
/// structure's offset plus `queue_notify_off * notify_off_multiplier`,
/// refused when the two bytes fall outside the structure (Linux
/// `vp_modern_map_vq_notify`), outside the BAR, or unaligned.
pub fn notify_offset(cap: &VirtioCap, queue_notify_off: u16, bar_len: u64) -> Option<u64> {
    let rel = u64::from(queue_notify_off) * u64::from(cap.notify_off_multiplier);
    if rel + 2 > u64::from(cap.length) {
        return None;
    }
    let off = u64::from(cap.offset) + rel;
    (off + 2 <= bar_len && off & 1 == 0).then_some(off)
}

// ── Features ────────────────────────────────────────────────────────

const fn bit(n: u64) -> u64 {
    1 << n
}

/// Every feature the module can honour: VirtIO 1.x, platform DMA
/// addressing (the module hands the device `narf_dma_addr` bus addresses),
/// `size_max`, read-only, `blk_size` and cache flush.
pub const DRIVER_FEATURES: u64 = bit(VIRTIO_F_VERSION_1)
    | bit(VIRTIO_F_ACCESS_PLATFORM)
    | bit(VIRTIO_BLK_F_SIZE_MAX)
    | bit(VIRTIO_BLK_F_RO)
    | bit(VIRTIO_BLK_F_BLK_SIZE)
    | bit(VIRTIO_BLK_F_FLUSH);

/// The features to accept from `offered`, or `None` for a device without
/// `VIRTIO_F_VERSION_1` (a legacy-only device). A configuration field the
/// mapped device-configuration window (`device_cfg_len` bytes) cannot hold
/// is not negotiated.
pub fn negotiate(offered: u64, device_cfg_len: u64) -> Option<u64> {
    if offered & bit(VIRTIO_F_VERSION_1) == 0 {
        return None;
    }
    let mut want = DRIVER_FEATURES;
    if device_cfg_len < VIRTIO_BLK_CFG_SIZE_MAX + 4 {
        want &= !bit(VIRTIO_BLK_F_SIZE_MAX);
    }
    if device_cfg_len < VIRTIO_BLK_CFG_BLK_SIZE + 4 {
        want &= !bit(VIRTIO_BLK_F_BLK_SIZE);
    }
    Some(offered & want)
}

/// Whether feature bit number `feature` is in `features`.
pub fn has(features: u64, feature: u64) -> bool {
    features & bit(feature) != 0
}

// ── Device configuration and geometry ───────────────────────────────

/// The fields of `struct virtio_blk_config` the module reads. A field whose
/// feature was not negotiated reads as 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlkConfig {
    /// Capacity in 512-byte sectors.
    pub capacity: u64,
    pub size_max: u32,
    pub blk_size: u32,
}

/// One read of the configuration bracketed by `config_generation`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigSample {
    pub generation_before: u8,
    pub config: BlkConfig,
    pub generation_after: u8,
}

/// Reads tried before a configuration that keeps changing is given up on.
pub const CONFIG_READ_TRIES: u32 = 8;

/// A configuration snapshot no change crossed (VirtIO 1.2 §4.1.4.3.1: the
/// driver re-reads while `config_generation` moves), or `None` after
/// [`CONFIG_READ_TRIES`] torn reads. The built-in driver's capacity read
/// (`blk_pci::stable_capacity`) applies the same rule.
pub fn stable_config<E, S: FnMut() -> Result<ConfigSample, E>>(
    mut sample: S,
) -> Result<Option<BlkConfig>, E> {
    for _ in 0..CONFIG_READ_TRIES {
        let s = sample()?;
        if s.generation_before == s.generation_after {
            return Ok(Some(s.config));
        }
    }
    Ok(None)
}

/// `narf_blk_register` flag: completed writes may sit in a volatile cache.
pub const BLK_FLAG_VOLATILE_CACHE: u64 = 1 << 0;
/// `narf_blk_register` flag: the medium refuses writes.
pub const BLK_FLAG_READ_ONLY: u64 = 1 << 1;
/// Largest request `narf_blk_register` accepts (`max_blocks * lba_size`).
pub const MAX_REQUEST_BYTES: u64 = 1 << 20;

/// What the module registers the disk with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// log2 of the logical block size (9..=12).
    pub lba_shift: u32,
    /// Capacity in logical blocks.
    pub capacity: u64,
    /// Largest request, in logical blocks.
    pub max_blocks: u32,
    /// `BLK_FLAG_*`.
    pub flags: u64,
}

/// The disk geometry for negotiated `features`, configuration `config` and
/// a data buffer of `data_len` contiguous bytes, or `None` for a device
/// the module cannot serve.
///
/// * Block size: `blk_size` when `VIRTIO_BLK_F_BLK_SIZE` is negotiated,
///   else 512. It must be a power of two in 512..=4096 (Linux fails the
///   probe on an invalid one; NARF's block layer stops at 4096).
/// * Capacity stays in 512-byte sectors on the wire; the disk reports
///   whole logical blocks.
/// * One request is one data segment, so it is bounded by the data buffer,
///   by `size_max` when negotiated (Linux `max_segment_size`) and by
///   [`MAX_REQUEST_BYTES`].
/// * `VIRTIO_BLK_F_FLUSH` means a volatile write cache (Linux
///   `virtblk_get_cache_mode` without `VIRTIO_BLK_F_CONFIG_WCE`);
///   `VIRTIO_BLK_F_RO` a read-only disk.
pub fn geometry(features: u64, config: &BlkConfig, data_len: u64) -> Option<Geometry> {
    let block = if has(features, VIRTIO_BLK_F_BLK_SIZE) {
        config.blk_size
    } else {
        1 << VIRTIO_BLK_SECTOR_SHIFT
    };
    if !block.is_power_of_two() || !(512..=4096).contains(&block) {
        return None;
    }
    let lba_shift = block.trailing_zeros();
    let capacity = config.capacity >> (lba_shift - VIRTIO_BLK_SECTOR_SHIFT);
    let mut max_bytes = data_len.min(MAX_REQUEST_BYTES);
    if has(features, VIRTIO_BLK_F_SIZE_MAX) {
        max_bytes = max_bytes.min(u64::from(config.size_max));
    }
    let max_blocks = max_bytes >> lba_shift;
    if capacity == 0 || max_blocks == 0 {
        return None;
    }
    let mut flags = 0;
    if has(features, VIRTIO_BLK_F_FLUSH) {
        flags |= BLK_FLAG_VOLATILE_CACHE;
    }
    if has(features, VIRTIO_BLK_F_RO) {
        flags |= BLK_FLAG_READ_ONLY;
    }
    Some(Geometry {
        lba_shift,
        capacity,
        // `max_bytes <= 1 MiB`, so this fits.
        max_blocks: max_blocks as u32,
        flags,
    })
}

/// Bytes of a buffer that are physically contiguous from its start:
/// `page_addr(n)` is the bus address of page `n` (of `pages`, each
/// `page_len` bytes, a power of two).
pub fn contiguous_len<E, A: FnMut(u64) -> Result<u64, E>>(
    pages: u64,
    page_len: u64,
    mut page_addr: A,
) -> Result<u64, E> {
    let base = page_addr(0)?;
    let mut page = 1;
    while page < pages {
        if page_addr(page)? != base.wrapping_add(page * page_len) {
            break;
        }
        page += 1;
    }
    Ok(page * page_len)
}

// ── The virtqueue ───────────────────────────────────────────────────

/// Largest queue the module programs: one request is in flight at a time,
/// so a few entries suffice and the whole ring fits one page.
pub const QUEUE_SIZE_MAX: u16 = 8;
/// Smallest usable queue: the fixed chains use descriptors 0..=3.
pub const QUEUE_SIZE_MIN: u16 = 4;

/// The queue size to program for a device whose queue holds at most
/// `device_max` entries: the largest power of two in
/// [`QUEUE_SIZE_MIN`]..=[`QUEUE_SIZE_MAX`] that fits (VirtIO 1.2 §4.1.4.3:
/// the driver may shrink `queue_size`), or `None`.
pub fn queue_size(device_max: u16) -> Option<u16> {
    let mut size = QUEUE_SIZE_MAX;
    while size > device_max {
        size >>= 1;
    }
    (size >= QUEUE_SIZE_MIN).then_some(size)
}

// Layout of the module's one ring page. Each part sits at its own fixed
// offset (VirtIO 1.x programs the three ring addresses separately), sized
// for QUEUE_SIZE_MAX, with the request header and status byte after them.

/// Descriptor table (16-byte aligned).
pub const RING_DESC: u64 = 0x000;
/// Driver (available) ring: `flags`, `idx`, `ring[]` (2-byte aligned).
pub const RING_AVAIL: u64 = 0x100;
/// Device (used) ring: `flags`, `idx`, `ring[]` of `{id, len}` (4-byte
/// aligned).
pub const RING_USED: u64 = 0x200;
/// The request header (`struct virtio_blk_outhdr`).
pub const RING_HEADER: u64 = 0x300;
/// The status byte the device writes last.
pub const RING_STATUS: u64 = 0x310;
/// Bytes in the ring buffer.
pub const RING_BYTES: u64 = 0x1000;

/// `avail.flags`.
pub const AVAIL_FLAGS: u64 = RING_AVAIL;
/// `avail.idx`.
pub const AVAIL_IDX: u64 = RING_AVAIL + 2;
/// `used.idx`.
pub const USED_IDX: u64 = RING_USED + 2;

/// Read/write chain: header → data → status.
pub const DESC_HEADER: u16 = 0;
pub const DESC_DATA: u16 = 1;
pub const DESC_STATUS: u16 = 2;
/// Flush chain: a second header descriptor → status.
pub const DESC_FLUSH_HEADER: u16 = 3;

/// Status byte value before the device completes a request: not a status
/// the device writes.
pub const STATUS_PENDING: u8 = 0xFF;

const _: () = {
    assert!(RING_DESC % 16 == 0 && RING_AVAIL % 2 == 0 && RING_USED % 4 == 0);
    assert!(RING_DESC + QUEUE_SIZE_MAX as u64 * VIRTQ_DESC_LEN <= RING_AVAIL);
    // flags + idx + ring[] + used_event
    assert!(RING_AVAIL + 4 + 2 * QUEUE_SIZE_MAX as u64 + 2 <= RING_USED);
    // flags + idx + ring[] + avail_event
    assert!(RING_USED + 4 + VIRTQ_USED_ELEM_LEN * QUEUE_SIZE_MAX as u64 + 2 <= RING_HEADER);
    assert!(RING_HEADER + VIRTIO_BLK_OUTHDR_LEN as u64 <= RING_STATUS);
    assert!(RING_STATUS < RING_BYTES);
    assert!(DESC_FLUSH_HEADER < QUEUE_SIZE_MIN);
    assert!(QUEUE_SIZE_MIN.is_power_of_two() && QUEUE_SIZE_MAX.is_power_of_two());
};

/// Byte offset of descriptor `index`.
pub const fn desc_off(index: u16) -> u64 {
    RING_DESC + index as u64 * VIRTQ_DESC_LEN
}

/// Byte offset of `avail.ring[slot]`.
pub const fn avail_ring_off(slot: u16) -> u64 {
    RING_AVAIL + 4 + 2 * slot as u64
}

/// Byte offset of `used.ring[slot]`.
pub const fn used_elem_off(slot: u16) -> u64 {
    RING_USED + 4 + VIRTQ_USED_ELEM_LEN * slot as u64
}

/// A split-ring descriptor as two little-endian words: `addr`, then `len`,
/// `flags` and `next`.
pub const fn desc_words(addr: u64, len: u32, flags: u16, next: u16) -> (u64, u64) {
    (
        addr,
        len as u64 | (flags as u64) << 32 | (next as u64) << 48,
    )
}

/// The request header as two little-endian words: `type` (with a zero
/// `ioprio`), then `sector`.
pub const fn header_words(request_type: u32, sector: u64) -> (u64, u64) {
    (request_type as u64, sector)
}

// ── Requests ────────────────────────────────────────────────────────

/// `narf_blk_*` request ops.
pub const BLK_OP_READ: u32 = 0;
pub const BLK_OP_WRITE: u32 = 1;
pub const BLK_OP_FLUSH: u32 = 2;

/// One virtio-blk request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// `VIRTIO_BLK_T_*`.
    pub request_type: u32,
    /// First 512-byte sector.
    pub sector: u64,
    /// Data bytes (0 for a flush).
    pub data_len: u32,
    /// Descriptor flags of the data descriptor: `NEXT`, plus `WRITE` when
    /// the device writes the buffer (a read).
    pub data_flags: u16,
    /// First descriptor of the chain.
    pub head: u16,
}

/// The request for block op `op`, or `Ok(None)` for a flush of a device
/// without a volatile cache (there is nothing to drain), or a negative
/// errno for a request the disk cannot take.
pub fn plan(op: u32, lba: u64, count: u32, geometry: &Geometry) -> Result<Option<Plan>, i32> {
    if op == BLK_OP_FLUSH {
        if geometry.flags & BLK_FLAG_VOLATILE_CACHE == 0 {
            return Ok(None);
        }
        return Ok(Some(Plan {
            request_type: VIRTIO_BLK_T_FLUSH,
            sector: 0,
            data_len: 0,
            data_flags: 0,
            head: DESC_FLUSH_HEADER,
        }));
    }
    let (request_type, data_flags) = match op {
        BLK_OP_READ => (VIRTIO_BLK_T_IN, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE),
        BLK_OP_WRITE => (VIRTIO_BLK_T_OUT, VIRTQ_DESC_F_NEXT),
        _ => return Err(EINVAL),
    };
    if op == BLK_OP_WRITE && geometry.flags & BLK_FLAG_READ_ONLY != 0 {
        return Err(EROFS);
    }
    if count == 0
        || count > geometry.max_blocks
        || lba
            .checked_add(u64::from(count))
            .is_none_or(|end| end > geometry.capacity)
    {
        return Err(EINVAL);
    }
    let per_block = 1u64 << geometry.lba_shift.saturating_sub(VIRTIO_BLK_SECTOR_SHIFT);
    let sector = lba.checked_mul(per_block).ok_or(EINVAL)?;
    // `count <= max_blocks`, whose bytes are at most 1 MiB.
    let data_len = (u64::from(count) << geometry.lba_shift) as u32;
    Ok(Some(Plan {
        request_type,
        sector,
        data_len,
        data_flags,
        head: DESC_HEADER,
    }))
}

/// The errno for a completed request's status byte: 0 for
/// `VIRTIO_BLK_S_OK`, `-EOPNOTSUPP` for `VIRTIO_BLK_S_UNSUPP` and `-EIO`
/// otherwise (Linux `virtblk_result`).
pub fn status_errno(status: u8) -> i32 {
    match status {
        VIRTIO_BLK_S_OK => 0,
        VIRTIO_BLK_S_UNSUPP => EOPNOTSUPP,
        _ => EIO,
    }
}

/// `vd<letter>` for disk `index` (Linux `virtblk_name_format` for the
/// first 26 disks), or `None` past `vdz`.
pub fn disk_name(index: u8) -> Option<[u8; 3]> {
    // Not `then_some`: its argument is built even past `vdz`, where
    // `b'a' + index` overflows.
    if index < 26 {
        Some([b'v', b'd', b'a' + index])
    } else {
        None
    }
}
