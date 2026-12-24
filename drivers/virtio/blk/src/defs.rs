// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio-blk and modern virtio-PCI wire definitions shared by both builds.
//!
//! Values are from the VirtIO 1.2 specification
//! (<https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>):
//! §4.1.4 (PCI capabilities and the common configuration layout), §2.1
//! (device status), §6 (reserved feature bits), §2.7 (split virtqueue
//! flags) and §5.2 (block device). The built-in driver in
//! `narf-drivers-virtio` re-exports these items under their old paths
//! (`blk_pci`, `blk`, `pci`, `queue`, the crate root), so the built-in and
//! module builds program identical values. Types match the built-in
//! originals: feature bits are bit *numbers* (`u64`), register offsets are
//! `u64`, status bits are `u32`.

// ── PCI identity (§4.1.2) ───────────────────────────────────────────

/// Red Hat / Qumranet virtio PCI vendor id.
pub const VIRTIO_BLK_PCI_VENDOR: u16 = 0x1AF4;
/// Modern (non-transitional) virtio-blk: `0x1040 + VIRTIO_ID_BLOCK`.
pub const VIRTIO_BLK_PCI_DEVICE: u16 = 0x1042;
/// Transitional virtio-blk (legacy I/O BAR plus the modern capabilities).
/// The built-in driver binds only [`VIRTIO_BLK_PCI_DEVICE`]; the module
/// also takes this id and drives its modern interface.
pub const VIRTIO_BLK_PCI_DEVICE_TRANSITIONAL: u16 = 0x1001;

/// Virtio device type of a block device (§5).
pub const VIRTIO_ID_BLOCK: u32 = 2;

// ── Vendor-specific capabilities (§4.1.4) ───────────────────────────

/// PCI capability id virtio uses for its structure capabilities.
pub const VIRTIO_PCI_CAP_VENDOR: u8 = 0x09;
/// `cfg_type`: common configuration.
pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
/// `cfg_type`: notifications.
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
/// `cfg_type`: ISR status.
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
/// `cfg_type`: device-specific configuration.
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;
/// `cfg_type`: PCI configuration access window.
pub const VIRTIO_PCI_CAP_PCI_CFG: u8 = 5;

/// `struct virtio_pci_cap` field offsets: `cap_vndr`, `cap_next`,
/// `cap_len` and `cfg_type` share dword 0.
pub const VIRTIO_PCI_CAP_BAR: u16 = 4;
/// Offset of the structure within its BAR (`le32`).
pub const VIRTIO_PCI_CAP_OFFSET: u16 = 8;
/// Length of the structure (`le32`).
pub const VIRTIO_PCI_CAP_LENGTH: u16 = 12;
/// `struct virtio_pci_notify_cap::notify_off_multiplier` (`le32`).
pub const VIRTIO_PCI_NOTIFY_CAP_MULT: u16 = 16;
/// Bytes in `struct virtio_pci_cap`.
pub const VIRTIO_PCI_CAP_LEN: u8 = 16;
/// Bytes in `struct virtio_pci_notify_cap`.
pub const VIRTIO_PCI_NOTIFY_CAP_LEN: u8 = 20;

// ── Common configuration (§4.1.4.3) ─────────────────────────────────

pub const CC_DEVICE_FEATURE_SELECT: u64 = 0x00;
pub const CC_DEVICE_FEATURE: u64 = 0x04;
pub const CC_DRIVER_FEATURE_SELECT: u64 = 0x08;
pub const CC_DRIVER_FEATURE: u64 = 0x0C;
pub const CC_MSIX_CONFIG: u64 = 0x10;
pub const CC_NUM_QUEUES: u64 = 0x12;
pub const CC_DEVICE_STATUS: u64 = 0x14;
pub const CC_CONFIG_GENERATION: u64 = 0x15;
pub const CC_QUEUE_SELECT: u64 = 0x16;
pub const CC_QUEUE_SIZE: u64 = 0x18;
pub const CC_QUEUE_MSIX_VECTOR: u64 = 0x1A;
pub const CC_QUEUE_ENABLE: u64 = 0x1C;
pub const CC_QUEUE_NOTIFY_OFF: u64 = 0x1E;
pub const CC_QUEUE_DESC: u64 = 0x20;
pub const CC_QUEUE_DRIVER: u64 = 0x28;
pub const CC_QUEUE_DEVICE: u64 = 0x30;
/// Bytes of the common configuration every VirtIO 1.0 device implements
/// (through `queue_device`).
pub const CC_LEN: u64 = 0x38;

/// "No MSI-X vector" for `msix_config` / `queue_msix_vector`.
pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

// ── Device status (§2.1) and transport feature bits (§6) ────────────

pub const VIRTIO_STATUS_ACKNOWLEDGE: u32 = 1;
pub const VIRTIO_STATUS_DRIVER: u32 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u32 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u32 = 8;
pub const VIRTIO_STATUS_FAILED: u32 = 128;

/// Feature bit number: the device complies with VirtIO 1.0 or later.
pub const VIRTIO_F_VERSION_1: u64 = 32;
/// Feature bit number: the device's DMA goes through the platform's address
/// translation, so the driver must hand it bus addresses.
pub const VIRTIO_F_ACCESS_PLATFORM: u64 = 33;

// ── Split virtqueue flags (§2.7) ────────────────────────────────────

pub const VIRTQ_DESC_F_NEXT: u16 = 1;
pub const VIRTQ_DESC_F_WRITE: u16 = 2;
pub const VIRTQ_DESC_F_INDIRECT: u16 = 4;
/// `avail.flags`: the driver does not want used-buffer notifications.
pub const VIRTQ_AVAIL_F_NO_INTERRUPT: u16 = 1;

/// Bytes in one split-ring descriptor (`addr`, `len`, `flags`, `next`).
pub const VIRTQ_DESC_LEN: u64 = 16;
/// Bytes in one used-ring element (`id`, `len`).
pub const VIRTQ_USED_ELEM_LEN: u64 = 8;

// ── Block device (§5.2) ─────────────────────────────────────────────

/// Feature bit number: `size_max` bounds every data segment.
pub const VIRTIO_BLK_F_SIZE_MAX: u64 = 1;
/// Feature bit number: `seg_max` bounds the data segments per request.
pub const VIRTIO_BLK_F_SEG_MAX: u64 = 2;
/// Feature bit number: the device is read-only.
pub const VIRTIO_BLK_F_RO: u64 = 5;
/// Feature bit number: `blk_size` is the logical block size.
pub const VIRTIO_BLK_F_BLK_SIZE: u64 = 6;
/// Feature bit number: cache flush (`VIRTIO_BLK_T_FLUSH`) is supported.
pub const VIRTIO_BLK_F_FLUSH: u64 = 9;
/// Feature bit number: discard (`VIRTIO_BLK_T_DISCARD`) is supported.
pub const VIRTIO_BLK_F_DISCARD: u64 = 13;
/// Feature bit number: write zeroes (`VIRTIO_BLK_T_WRITE_ZEROES`).
pub const VIRTIO_BLK_F_WRITE_ZEROES: u64 = 14;
/// Feature bit number: geometry (`cylinders`/`heads`/`sectors`).
pub const VIRTIO_BLK_F_GEOMETRY: u64 = 4;
/// Feature bit number: topology fields are valid.
pub const VIRTIO_BLK_F_TOPOLOGY: u64 = 10;
/// Feature bit number: writeback mode (`wce`) is in config.
pub const VIRTIO_BLK_F_CONFIG_WCE: u64 = 11;
/// Feature bit number: more than one request queue (`num_queues`).
pub const VIRTIO_BLK_F_MQ: u64 = 12;
/// Feature bit number: storage lifetime (`VIRTIO_BLK_T_GET_LIFETIME`).
pub const VIRTIO_BLK_F_LIFETIME: u64 = 15;
/// Feature bit number: secure erase (`VIRTIO_BLK_T_SECURE_ERASE`).
pub const VIRTIO_BLK_F_SECURE_ERASE: u64 = 16;
/// Feature bit number: zoned device characteristics are in config.
pub const VIRTIO_BLK_F_ZONED: u64 = 17;

/// Request types (`struct virtio_blk_outhdr::type`).
pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub const VIRTIO_BLK_T_DISCARD: u32 = 11;
pub const VIRTIO_BLK_T_WRITE_ZEROES: u32 = 13;
/// Get device ID string.
pub const VIRTIO_BLK_T_GET_ID: u32 = 8;
/// Get storage lifetime information.
pub const VIRTIO_BLK_T_GET_LIFETIME: u32 = 10;
/// Secure erase; segment payload as for discard.
pub const VIRTIO_BLK_T_SECURE_ERASE: u32 = 14;

/// Completion status byte.
pub const VIRTIO_BLK_S_OK: u8 = 0;
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// Bytes in the request header (`type`, `ioprio`/reserved, `sector`).
pub const VIRTIO_BLK_OUTHDR_LEN: u32 = 16;
/// `sector` and `capacity` are always in 512-byte units, whatever
/// `blk_size` says.
pub const VIRTIO_BLK_SECTOR_SHIFT: u32 = 9;

/// `struct virtio_blk_config` field offsets.
pub const VIRTIO_BLK_CFG_CAPACITY: u64 = 0;
pub const VIRTIO_BLK_CFG_SIZE_MAX: u64 = 8;
pub const VIRTIO_BLK_CFG_SEG_MAX: u64 = 12;
pub const VIRTIO_BLK_CFG_BLK_SIZE: u64 = 20;
/// `max_discard_sectors` (le32), valid under `VIRTIO_BLK_F_DISCARD`.
pub const VIRTIO_BLK_CFG_MAX_DISCARD_SECTORS: u64 = 36;
/// `max_discard_seg` (le32).
pub const VIRTIO_BLK_CFG_MAX_DISCARD_SEG: u64 = 40;
/// `discard_sector_alignment` (le32, in 512-byte sectors).
pub const VIRTIO_BLK_CFG_DISCARD_SECTOR_ALIGNMENT: u64 = 44;
/// `max_write_zeroes_sectors` (le32), valid under F_WRITE_ZEROES.
pub const VIRTIO_BLK_CFG_MAX_WRITE_ZEROES_SECTORS: u64 = 48;
/// `max_write_zeroes_seg` (le32).
pub const VIRTIO_BLK_CFG_MAX_WRITE_ZEROES_SEG: u64 = 52;
/// `write_zeroes_may_unmap` (u8).
pub const VIRTIO_BLK_CFG_WRITE_ZEROES_MAY_UNMAP: u64 = 56;
/// `geometry.cylinders` (le16), valid under F_GEOMETRY.
pub const VIRTIO_BLK_CFG_GEOMETRY_CYLINDERS: u64 = 16;
/// `topology.physical_block_exp` (u8), valid under F_TOPOLOGY.
pub const VIRTIO_BLK_CFG_TOPOLOGY_PHYSICAL_BLOCK_EXP: u64 = 24;
/// `topology.alignment_offset` (u8).
pub const VIRTIO_BLK_CFG_TOPOLOGY_ALIGNMENT_OFFSET: u64 = 25;
/// `topology.min_io_size` (le16, in logical blocks).
pub const VIRTIO_BLK_CFG_TOPOLOGY_MIN_IO_SIZE: u64 = 26;
/// `topology.opt_io_size` (le32, in logical blocks).
pub const VIRTIO_BLK_CFG_TOPOLOGY_OPT_IO_SIZE: u64 = 28;
/// `wce` (u8), valid under F_CONFIG_WCE.
pub const VIRTIO_BLK_CFG_WCE: u64 = 32;
/// `num_queues` (le16), valid under F_MQ.
pub const VIRTIO_BLK_CFG_NUM_QUEUES: u64 = 34;
/// `max_secure_erase_sectors` (le32), valid under F_SECURE_ERASE.
pub const VIRTIO_BLK_CFG_MAX_SECURE_ERASE_SECTORS: u64 = 60;
/// `max_secure_erase_seg` (le32).
pub const VIRTIO_BLK_CFG_MAX_SECURE_ERASE_SEG: u64 = 64;
/// `secure_erase_sector_alignment` (le32, in 512-byte sectors).
pub const VIRTIO_BLK_CFG_SECURE_ERASE_SECTOR_ALIGNMENT: u64 = 68;
/// `zoned.zone_sectors` (le32), valid under F_ZONED.
pub const VIRTIO_BLK_CFG_ZONED_ZONE_SECTORS: u64 = 72;
/// `zoned.max_open_zones` (le32).
pub const VIRTIO_BLK_CFG_ZONED_MAX_OPEN_ZONES: u64 = 76;
/// `zoned.max_active_zones` (le32).
pub const VIRTIO_BLK_CFG_ZONED_MAX_ACTIVE_ZONES: u64 = 80;
/// `zoned.max_append_sectors` (le32).
pub const VIRTIO_BLK_CFG_ZONED_MAX_APPEND_SECTORS: u64 = 84;
/// `zoned.write_granularity` (le32, in 512-byte sectors).
pub const VIRTIO_BLK_CFG_ZONED_WRITE_GRANULARITY: u64 = 88;
/// `zoned.model` (u8).
pub const VIRTIO_BLK_CFG_ZONED_MODEL: u64 = 92;
