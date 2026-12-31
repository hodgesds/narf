// SPDX-License-Identifier: GPL-2.0-only
// Copyright IBM Corp. 2007
// Copyright Red Hat, Inc. 2014
// Copyright 2007 Rusty Russell IBM Corporation
// Linux sources for portions of this file:
// - drivers/block/virtio_blk.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/block/virtio_blk.c
// - drivers/virtio/virtio_pci_modern.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/virtio/virtio_pci_modern.c
//   Original authors: Anthony Liguori, Rusty Russell, Michael S. Tsirkin
// - drivers/virtio/virtio_ring.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/virtio/virtio_ring.c
//   Original authors: Rusty Russell
// Modified for NARF. Attribution updated 2026-12-12.

//! Loadable-module virtio-blk driver (`virtio_blk.ko`): a polled virtio-blk
//! PCI driver that publishes each device as a module-backed disk.
//!
//! Everything goes through KSYMTAB exports (`modules/src/kabi.rs`); a module
//! build links no kernel crate, and cargo narf's `nm -u` gate enforces it.
//!
//! Probe follows Linux `virtio_pci_modern_probe` + `virtio_dev_probe` +
//! `virtblk_probe`: find the common, notify and device-configuration
//! structures among the vendor capabilities ([`codec::find_caps`]), map
//! their BARs with Device attributes, reset, ACKNOWLEDGE + DRIVER, negotiate
//! features, FEATURES_OK, set up queue 0 (Linux `setup_vq`: size, ring
//! addresses, no MSI-X vector, notify offset, then enable), read the block
//! configuration under `config_generation`, DRIVER_OK, and register
//! `vd<letter>` with `narf_blk_register`.
//!
//! The datapath is one split virtqueue in a module-owned DMA page holding
//! the descriptor table, both rings, the request header and the status
//! byte, plus a 64 KiB DMA data buffer. Requests are synchronous and one at
//! a time (the kernel serialises them per disk), so the chains are fixed:
//! descriptors 0 → 1 → 2 (header, data, status) for reads and writes, 3 → 2
//! for a flush. Each request copies write data in with `narf_blk_copy_in`,
//! fills the header, publishes the chain head in the available ring, kicks
//! the queue's notify register, waits for the used index with
//! `narf_dma_wait8`, checks the used element and the status byte, and copies
//! read data out with `narf_blk_copy_out`. The driver asks for no
//! interrupts (`VIRTQ_AVAIL_F_NO_INTERRUPT`, INTx disabled, no MSI-X
//! vector).
//!
//! A system sleep resets the device (`virtblk_freeze`), and the resume gives
//! it the same features and the same ring again, empty (`virtblk_restore`). The
//! kernel holds the requests of the disk back meanwhile.
//!
//! The built-in driver (`narf-drivers-virtio`: `blk_pci` + `blk_mq`) stays
//! the full one: MSI-X completion, many requests in flight, multi-segment
//! chains, sysfs.

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::codec::{
    self, BlkConfig, ConfigSample, Geometry, VirtioCap, AVAIL_FLAGS, AVAIL_IDX, DESC_DATA,
    DESC_FLUSH_HEADER, DESC_HEADER, DESC_STATUS, RING_AVAIL, RING_BYTES, RING_DESC, RING_HEADER,
    RING_STATUS, RING_USED, STATUS_PENDING, USED_IDX,
};
use crate::defs::{
    CC_CONFIG_GENERATION, CC_DEVICE_FEATURE, CC_DEVICE_FEATURE_SELECT, CC_DEVICE_STATUS,
    CC_DRIVER_FEATURE, CC_DRIVER_FEATURE_SELECT, CC_LEN, CC_MSIX_CONFIG, CC_NUM_QUEUES,
    CC_QUEUE_DESC, CC_QUEUE_DEVICE, CC_QUEUE_DRIVER, CC_QUEUE_ENABLE, CC_QUEUE_MSIX_VECTOR,
    CC_QUEUE_NOTIFY_OFF, CC_QUEUE_SELECT, CC_QUEUE_SIZE, VIRTIO_BLK_CFG_BLK_SIZE,
    VIRTIO_BLK_CFG_CAPACITY, VIRTIO_BLK_CFG_SIZE_MAX, VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_SIZE_MAX,
    VIRTIO_BLK_OUTHDR_LEN, VIRTIO_BLK_PCI_DEVICE, VIRTIO_BLK_PCI_DEVICE_TRANSITIONAL,
    VIRTIO_BLK_PCI_VENDOR, VIRTIO_BLK_T_OUT, VIRTIO_MSI_NO_VECTOR, VIRTIO_STATUS_ACKNOWLEDGE,
    VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK,
    VIRTQ_AVAIL_F_NO_INTERRUPT, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
};

const PAGE: u64 = 4096;
/// Per-request data buffer: 64 KiB in 16 pages (one data segment while the
/// pages are physically contiguous; see `codec::contiguous_len`).
const DATA_PAGES: u64 = 16;
const DATA_LEN: u64 = DATA_PAGES * PAGE;

/// Per-wait limit of `narf_dma_wait8` (1 s).
const WAIT_NS: u64 = 1_000_000_000;
/// One request may take this many waits (Linux's default block request
/// timeout, 30 s) before the controller is declared lost.
const REQUEST_WAITS: u32 = 30;
/// Reset completes when `device_status` reads 0 (Linux `vp_reset` polls it
/// every millisecond); give up after one second.
const RESET_POLLS: u32 = 1000;
const RESET_POLL_NS: u64 = 1_000_000;

/// The only queue this driver uses.
const QUEUE: u16 = 0;

const EIO: i32 = -5;
const ENOMEM: i32 = -12;
const EBUSY: i32 = -16;
const EEXIST: i32 = -17;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const ETIMEDOUT: i32 = -110;

// `narf_register_device_pm` events.
const PM_SUSPEND: u32 = 1;
const PM_RESUME: u32 = 2;

const PCI_CMD_MEM_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;
const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;

unsafe extern "C" {
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
    fn narf_pci_enable(dev: u64, cmd_bits: u16) -> i32;
    fn narf_pci_config_read32(dev: u64, offset: u16, out: *mut u32) -> i32;
    fn narf_bar_map_control(dev: u64, bar_idx: u8) -> u64;
    fn narf_bar_len(dev: u64, bar: u64, out_len: *mut u64) -> i32;
    fn narf_mmio_read8(dev: u64, bar: u64, off: u64, out: *mut u8) -> i32;
    fn narf_mmio_read16(dev: u64, bar: u64, off: u64, out: *mut u16) -> i32;
    fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
    fn narf_mmio_write8(dev: u64, bar: u64, off: u64, val: u8) -> i32;
    fn narf_mmio_write16(dev: u64, bar: u64, off: u64, val: u16) -> i32;
    fn narf_mmio_write32(dev: u64, bar: u64, off: u64, val: u32) -> i32;
    fn narf_udelay(ns: u64) -> i32;
    fn narf_dma_alloc(dev: u64, len: usize) -> u64;
    fn narf_dma_addr(dev: u64, dma: u64, off: u64, out: *mut u64) -> i32;
    fn narf_dma_write(dev: u64, dma: u64, off: u64, src: *const u8, len: usize) -> i32;
    fn narf_dma_read(dev: u64, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32;
    fn narf_dma_wait8(dev: u64, dma: u64, off: u64, mask: u8, expected: u8, timeout_ns: u64)
        -> i32;
    fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;
    fn narf_register_device_pm(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_blk_register(
        dev: u64,
        name: *const u8,
        name_len: usize,
        geometry: *const u64,
        request: usize,
        cookie: u64,
    ) -> i32;
    fn narf_blk_copy_in(
        dev: u64,
        request: u64,
        dma: u64,
        dma_off: u64,
        req_off: usize,
        len: usize,
    ) -> i32;
    fn narf_blk_copy_out(
        dev: u64,
        request: u64,
        dma: u64,
        dma_off: u64,
        req_off: usize,
        len: usize,
    ) -> i32;
}

/// One virtio-blk function. Every field is written by its probe before
/// `ready` is published.
struct Controller {
    dev: AtomicU64,
    /// Common configuration: BAR handle and offset in that BAR.
    common_bar: AtomicU64,
    common_off: AtomicU64,
    /// Queue 0's notification register: BAR handle and offset.
    notify_bar: AtomicU64,
    notify_off: AtomicU64,
    /// The ring page and the data buffer (DMA handles).
    ring: AtomicU64,
    data: AtomicU64,
    queue_size: AtomicU32,
    /// The features that the device has.
    features: AtomicU64,
    /// Next `avail.idx` to publish / next `used.idx` to expect, minus one.
    avail_idx: AtomicU32,
    used_idx: AtomicU32,
    lba_shift: AtomicU32,
    capacity: AtomicU64,
    max_blocks: AtomicU32,
    flags: AtomicU64,
    /// Serialises requests; the kernel already serialises them per disk, so
    /// this only guards against a probe racing its own first request.
    busy: AtomicBool,
    /// Requests may run.
    ready: AtomicBool,
    /// The device reached DRIVER_OK and holds this driver's ring addresses:
    /// exit must reset it before its DMA buffers may go.
    live: AtomicBool,
    /// A system sleep has reset the device.
    asleep: AtomicBool,
}

impl Controller {
    const fn new() -> Self {
        Self {
            dev: AtomicU64::new(0),
            common_bar: AtomicU64::new(0),
            common_off: AtomicU64::new(0),
            notify_bar: AtomicU64::new(0),
            notify_off: AtomicU64::new(0),
            ring: AtomicU64::new(0),
            data: AtomicU64::new(0),
            queue_size: AtomicU32::new(0),
            features: AtomicU64::new(0),
            avail_idx: AtomicU32::new(0),
            used_idx: AtomicU32::new(0),
            lba_shift: AtomicU32::new(0),
            capacity: AtomicU64::new(0),
            max_blocks: AtomicU32::new(0),
            flags: AtomicU64::new(0),
            busy: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            live: AtomicBool::new(false),
            asleep: AtomicBool::new(false),
        }
    }

    fn common(&self) -> Window {
        Window {
            dev: self.dev.load(Ordering::Relaxed),
            bar: self.common_bar.load(Ordering::Relaxed),
            base: self.common_off.load(Ordering::Relaxed),
        }
    }
}

/// Module builds have no allocator. Slots are never recycled while module
/// text is live, so a stale cookie cannot reach a newer device. Eight is
/// also the kernel's per-module disk limit.
const MAX_CONTROLLERS: usize = 8;
static CONTROLLERS: [Controller; MAX_CONTROLLERS] = [const { Controller::new() }; MAX_CONTROLLERS];

/// Zeroes for clearing the ring page (in `.rodata`; a stack array would
/// lower to a `memset` call the module cannot link).
static ZEROES: [u8; 256] = [0; 256];

fn log(msg: &[u8]) {
    // SAFETY: `msg` is live for the call.
    unsafe {
        let _ = narf_printk(msg.as_ptr(), msg.len());
    }
}

fn rc(code: i32) -> Result<(), i32> {
    match code {
        0 => Ok(()),
        err => Err(err),
    }
}

/// A virtio structure: `base` bytes into the BAR behind handle `bar`.
#[derive(Clone, Copy)]
struct Window {
    dev: u64,
    bar: u64,
    base: u64,
}

impl Window {
    fn r8(self, off: u64) -> Result<u8, i32> {
        let mut value = 0u8;
        // SAFETY: the kernel validates the handle and bounds; `value` is a
        // writable local.
        rc(unsafe { narf_mmio_read8(self.dev, self.bar, self.base + off, &mut value) })?;
        Ok(value)
    }

    fn r16(self, off: u64) -> Result<u16, i32> {
        let mut value = 0u16;
        // SAFETY: as `r8`; `value` is an aligned local.
        rc(unsafe { narf_mmio_read16(self.dev, self.bar, self.base + off, &mut value) })?;
        Ok(value)
    }

    fn r32(self, off: u64) -> Result<u32, i32> {
        let mut value = 0u32;
        // SAFETY: as `r16`.
        rc(unsafe { narf_mmio_read32(self.dev, self.bar, self.base + off, &mut value) })?;
        Ok(value)
    }

    fn w8(self, off: u64, value: u8) -> Result<(), i32> {
        // SAFETY: the kernel validates the handle and bounds.
        rc(unsafe { narf_mmio_write8(self.dev, self.bar, self.base + off, value) })
    }

    fn w16(self, off: u64, value: u16) -> Result<(), i32> {
        // SAFETY: as `w8`.
        rc(unsafe { narf_mmio_write16(self.dev, self.bar, self.base + off, value) })
    }

    fn w32(self, off: u64, value: u32) -> Result<(), i32> {
        // SAFETY: as `w8`.
        rc(unsafe { narf_mmio_write32(self.dev, self.bar, self.base + off, value) })
    }

    /// A 64-bit common-configuration field as two 32-bit writes, low half
    /// first (VirtIO 1.2 §4.1.3.1).
    fn w64(self, off: u64, value: u64) -> Result<(), i32> {
        self.w32(off, value as u32)?;
        self.w32(off + 4, (value >> 32) as u32)
    }

    /// OR `bits` into `device_status` (Linux `virtio_add_status`).
    fn add_status(self, bits: u32) -> Result<(), i32> {
        let status = self.r8(CC_DEVICE_STATUS)?;
        self.w8(CC_DEVICE_STATUS, status | bits as u8)
    }
}

/// Reset the device and wait until `device_status` reads 0 (Linux
/// `vp_reset`). After a completed reset the device no longer touches any
/// ring or buffer.
fn reset(common: Window) -> Result<(), i32> {
    common.w8(CC_DEVICE_STATUS, 0)?;
    for _ in 0..RESET_POLLS {
        if common.r8(CC_DEVICE_STATUS)? == 0 {
            return Ok(());
        }
        // SAFETY: plain delay export.
        let _ = unsafe { narf_udelay(RESET_POLL_NS) };
    }
    Err(ETIMEDOUT)
}

fn cfg_read(dev: u64, offset: u16) -> Option<u32> {
    let mut value = 0u32;
    // SAFETY: `value` is a writable local; the kernel checks the offset.
    (unsafe { narf_pci_config_read32(dev, offset, &mut value) } == 0).then_some(value)
}

/// Map BAR `idx` with Device attributes (QEMU's virtio BAR is a
/// prefetchable 64-bit BAR; these are registers) and return the handle and
/// the BAR's length.
fn map_bar(dev: u64, idx: u8) -> Result<(u64, u64), i32> {
    // SAFETY: kernel export; `dev` is this probe's token.
    let bar = unsafe { narf_bar_map_control(dev, idx) };
    if bar == 0 {
        return Err(EIO);
    }
    let mut len = 0u64;
    // SAFETY: `len` is a writable local.
    rc(unsafe { narf_bar_len(dev, bar, &mut len) })?;
    Ok((bar, len))
}

fn dma_alloc(dev: u64, len: u64) -> Result<u64, i32> {
    // SAFETY: the buffer belongs to this device context until unload.
    match unsafe { narf_dma_alloc(dev, len as usize) } {
        0 => Err(ENOMEM),
        handle => Ok(handle),
    }
}

fn dma_addr(dev: u64, dma: u64, off: u64) -> Result<u64, i32> {
    let mut addr = 0u64;
    // SAFETY: `addr` is a writable local; the kernel checks the range.
    match unsafe { narf_dma_addr(dev, dma, off, &mut addr) } {
        0 if addr != 0 => Ok(addr),
        0 => Err(EIO),
        err => Err(err),
    }
}

fn dma_write(dev: u64, dma: u64, off: u64, bytes: &[u8]) -> Result<(), i32> {
    // SAFETY: `bytes` is live for the call; the kernel checks the range.
    rc(unsafe { narf_dma_write(dev, dma, off, bytes.as_ptr(), bytes.len()) })
}

fn dma_write_u16(dev: u64, dma: u64, off: u64, value: u16) -> Result<(), i32> {
    dma_write(dev, dma, off, &value.to_le_bytes())
}

fn dma_write_u64(dev: u64, dma: u64, off: u64, value: u64) -> Result<(), i32> {
    dma_write(dev, dma, off, &value.to_le_bytes())
}

/// Write a descriptor (`codec::desc_words`) at index `index`.
fn write_desc(dev: u64, ring: u64, index: u16, words: (u64, u64)) -> Result<(), i32> {
    let off = codec::desc_off(index);
    dma_write_u64(dev, ring, off, words.0)?;
    dma_write_u64(dev, ring, off + 8, words.1)
}

fn dma_zero(dev: u64, dma: u64, len: u64) -> Result<(), i32> {
    let mut off = 0;
    while off < len {
        dma_write(dev, dma, off, &ZEROES)?;
        off += ZEROES.len() as u64;
    }
    Ok(())
}

fn dma_read_u8(dev: u64, dma: u64, off: u64) -> Result<u8, i32> {
    let mut byte = 0u8;
    // SAFETY: `byte` is a writable local; the kernel checks the range.
    rc(unsafe { narf_dma_read(dev, dma, off, &mut byte, 1) })?;
    Ok(byte)
}

fn dma_read_u16(dev: u64, dma: u64, off: u64) -> Result<u16, i32> {
    let mut bytes = [0u8; 2];
    // SAFETY: as `dma_read_u8`.
    rc(unsafe { narf_dma_read(dev, dma, off, bytes.as_mut_ptr(), bytes.len()) })?;
    Ok(u16::from_le_bytes(bytes))
}

fn dma_read_u32(dev: u64, dma: u64, off: u64) -> Result<u32, i32> {
    let mut bytes = [0u8; 4];
    // SAFETY: as `dma_read_u8`.
    rc(unsafe { narf_dma_read(dev, dma, off, bytes.as_mut_ptr(), bytes.len()) })?;
    Ok(u32::from_le_bytes(bytes))
}

/// The mapped structures of one device.
#[derive(Clone, Copy)]
struct Mapped {
    common: Window,
    device: Window,
    /// Bytes of the device configuration inside both its capability and
    /// its BAR.
    device_len: u64,
    notify: VirtioCap,
    notify_bar: u64,
    notify_bar_len: u64,
}

/// Find and map the common, notify and device-configuration structures,
/// with Linux `vp_modern_map_capability`'s checks.
fn map_structures(dev: u64) -> Result<Mapped, i32> {
    let caps = codec::find_caps(|off| cfg_read(dev, off)).map_err(|_| ENODEV)?;
    let common = map_bar(dev, caps.common.bar)?;
    let notify = if caps.notify.bar == caps.common.bar {
        common
    } else {
        map_bar(dev, caps.notify.bar)?
    };
    let device = if caps.device.bar == caps.common.bar {
        common
    } else if caps.device.bar == caps.notify.bar {
        notify
    } else {
        map_bar(dev, caps.device.bar)?
    };
    // Common: the whole VirtIO 1.0 layout, dword aligned. Notify: one
    // 16-bit register, word aligned. Device: at least `capacity`.
    if !codec::region_ok(&caps.common, CC_LEN, 4, common.1)
        || !codec::region_ok(&caps.notify, 2, 2, notify.1)
        || !codec::region_ok(&caps.device, VIRTIO_BLK_CFG_CAPACITY + 8, 4, device.1)
    {
        return Err(ENODEV);
    }
    Ok(Mapped {
        common: Window {
            dev,
            bar: common.0,
            base: u64::from(caps.common.offset),
        },
        device: Window {
            dev,
            bar: device.0,
            base: u64::from(caps.device.offset),
        },
        device_len: codec::region_len(&caps.device, device.1),
        notify: caps.notify,
        notify_bar: notify.0,
        notify_bar_len: notify.1,
    })
}

/// One configuration read under `config_generation`.
fn sample_config(m: &Mapped, features: u64) -> Result<ConfigSample, i32> {
    let generation_before = m.common.r8(CC_CONFIG_GENERATION)?;
    let low = m.device.r32(VIRTIO_BLK_CFG_CAPACITY)?;
    let high = m.device.r32(VIRTIO_BLK_CFG_CAPACITY + 4)?;
    let size_max = if codec::has(features, VIRTIO_BLK_F_SIZE_MAX) {
        m.device.r32(VIRTIO_BLK_CFG_SIZE_MAX)?
    } else {
        0
    };
    let blk_size = if codec::has(features, VIRTIO_BLK_F_BLK_SIZE) {
        m.device.r32(VIRTIO_BLK_CFG_BLK_SIZE)?
    } else {
        0
    };
    let generation_after = m.common.r8(CC_CONFIG_GENERATION)?;
    Ok(ConfigSample {
        generation_before,
        config: BlkConfig {
            capacity: u64::from(low) | u64::from(high) << 32,
            size_max,
            blk_size,
        },
        generation_after,
    })
}

/// Tell the device the features, a subset of what it offers, and see that it
/// takes them.
fn set_features(common: Window, features: u64) -> Result<(), i32> {
    common.w32(CC_DRIVER_FEATURE_SELECT, 0)?;
    common.w32(CC_DRIVER_FEATURE, features as u32)?;
    common.w32(CC_DRIVER_FEATURE_SELECT, 1)?;
    common.w32(CC_DRIVER_FEATURE, (features >> 32) as u32)?;
    common.add_status(VIRTIO_STATUS_FEATURES_OK)?;
    if u32::from(common.r8(CC_DEVICE_STATUS)?) & VIRTIO_STATUS_FEATURES_OK == 0 {
        return Err(ENODEV);
    }
    Ok(())
}

/// Lay out the ring page, empty, and give it to the selected queue, which is
/// still to be enabled.
fn set_up_queue(
    dev: u64,
    common: Window,
    ring: u64,
    data: u64,
    queue_size: u16,
) -> Result<(), i32> {
    dma_zero(dev, ring, RING_BYTES)?;
    let desc_addr = dma_addr(dev, ring, RING_DESC)?;
    let avail_addr = dma_addr(dev, ring, RING_AVAIL)?;
    let used_addr = dma_addr(dev, ring, RING_USED)?;
    let header_addr = dma_addr(dev, ring, RING_HEADER)?;
    let status_addr = dma_addr(dev, ring, RING_STATUS)?;
    if desc_addr & 15 != 0 || avail_addr & 1 != 0 || used_addr & 3 != 0 {
        return Err(EINVAL);
    }
    let data_addr = dma_addr(dev, data, 0)?;

    // No used-buffer interrupts: completions are polled.
    dma_write_u16(dev, ring, AVAIL_FLAGS, VIRTQ_AVAIL_F_NO_INTERRUPT)?;
    // The fixed chains. Descriptor 1's length and direction are written per
    // request.
    let header_len = VIRTIO_BLK_OUTHDR_LEN;
    write_desc(
        dev,
        ring,
        DESC_HEADER,
        codec::desc_words(header_addr, header_len, VIRTQ_DESC_F_NEXT, DESC_DATA),
    )?;
    write_desc(
        dev,
        ring,
        DESC_DATA,
        codec::desc_words(data_addr, 0, VIRTQ_DESC_F_NEXT, DESC_STATUS),
    )?;
    write_desc(
        dev,
        ring,
        DESC_STATUS,
        codec::desc_words(status_addr, 1, VIRTQ_DESC_F_WRITE, 0),
    )?;
    write_desc(
        dev,
        ring,
        DESC_FLUSH_HEADER,
        codec::desc_words(header_addr, header_len, VIRTQ_DESC_F_NEXT, DESC_STATUS),
    )?;

    common.w16(CC_QUEUE_SIZE, queue_size)?;
    common.w64(CC_QUEUE_DESC, desc_addr)?;
    common.w64(CC_QUEUE_DRIVER, avail_addr)?;
    common.w64(CC_QUEUE_DEVICE, used_addr)?;
    common.w16(CC_QUEUE_MSIX_VECTOR, VIRTIO_MSI_NO_VECTOR)?;
    common.w16(CC_MSIX_CONFIG, VIRTIO_MSI_NO_VECTOR)
}

/// Everything after the reset, up to (not including) DRIVER_OK. Returns the
/// disk geometry.
fn set_up(ctrl: &Controller, dev: u64, m: &Mapped) -> Result<Geometry, i32> {
    let common = m.common;
    common.add_status(VIRTIO_STATUS_ACKNOWLEDGE)?;
    common.add_status(VIRTIO_STATUS_DRIVER)?;

    // Features (VirtIO 1.2 §3.1.1 steps 4-6).
    common.w32(CC_DEVICE_FEATURE_SELECT, 0)?;
    let low = common.r32(CC_DEVICE_FEATURE)?;
    common.w32(CC_DEVICE_FEATURE_SELECT, 1)?;
    let high = common.r32(CC_DEVICE_FEATURE)?;
    let offered = u64::from(low) | u64::from(high) << 32;
    let features = codec::negotiate(offered, m.device_len).ok_or(ENODEV)?;
    set_features(common, features)?;

    // Queue 0 (Linux `setup_vq`): it must exist and not be live yet.
    if common.r16(CC_NUM_QUEUES)? == 0 {
        return Err(ENODEV);
    }
    common.w16(CC_QUEUE_SELECT, QUEUE)?;
    let queue_size = codec::queue_size(common.r16(CC_QUEUE_SIZE)?).ok_or(ENODEV)?;
    if common.r16(CC_QUEUE_ENABLE)? != 0 {
        return Err(ENODEV);
    }

    let ring = dma_alloc(dev, RING_BYTES)?;
    let data = dma_alloc(dev, DATA_LEN)?;
    let data_len =
        codec::contiguous_len(DATA_PAGES, PAGE, |page| dma_addr(dev, data, page * PAGE))?;
    set_up_queue(dev, common, ring, data, queue_size)?;
    let notify_off = codec::notify_offset(
        &m.notify,
        common.r16(CC_QUEUE_NOTIFY_OFF)?,
        m.notify_bar_len,
    )
    .ok_or(ENODEV)?;
    common.w16(CC_QUEUE_ENABLE, 1)?;

    let config = codec::stable_config(|| sample_config(m, features))?.ok_or(EIO)?;
    let geometry = codec::geometry(features, &config, data_len).ok_or(ENODEV)?;

    ctrl.common_bar.store(common.bar, Ordering::Relaxed);
    ctrl.common_off.store(common.base, Ordering::Relaxed);
    ctrl.notify_bar.store(m.notify_bar, Ordering::Relaxed);
    ctrl.notify_off.store(notify_off, Ordering::Relaxed);
    ctrl.ring.store(ring, Ordering::Relaxed);
    ctrl.data.store(data, Ordering::Relaxed);
    ctrl.queue_size
        .store(u32::from(queue_size), Ordering::Relaxed);
    ctrl.features.store(features, Ordering::Relaxed);
    ctrl.avail_idx.store(0, Ordering::Relaxed);
    ctrl.used_idx.store(0, Ordering::Relaxed);
    ctrl.lba_shift.store(geometry.lba_shift, Ordering::Relaxed);
    ctrl.capacity.store(geometry.capacity, Ordering::Relaxed);
    ctrl.max_blocks
        .store(geometry.max_blocks, Ordering::Relaxed);
    ctrl.flags.store(geometry.flags, Ordering::Relaxed);
    Ok(geometry)
}

/// Bring the device to DRIVER_OK. Returns the disk geometry.
fn bring_up(ctrl: &Controller, dev: u64) -> Result<Geometry, i32> {
    // INTx off: completions are polled and no handler is bound.
    // SAFETY: kernel export; `dev` is the call-gated token of this probe.
    if unsafe {
        narf_pci_enable(
            dev,
            PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER | PCI_CMD_INTX_DISABLE,
        )
    } != 0
    {
        return Err(EIO);
    }
    let mapped = map_structures(dev)?;
    reset(mapped.common)?;
    // `set_up` hands the device the ring addresses: keep the DMA pinned
    // across teardown from before then until a reset proves the device let
    // go of them (MODULE_AUTHORING.md, "Live DMA rings and unload"; the
    // igc/e1000 protocol).
    // SAFETY: kernel export; `dev` is this probe's live context.
    rc(unsafe { narf_dma_retain_on_teardown(dev, 1) })?;
    let geometry = match set_up(ctrl, dev, &mapped) {
        Ok(geometry) => geometry,
        Err(err) => {
            // Linux `virtio_dev_probe`: tell the device the driver gave up,
            // then take the ring addresses back before the DMA may go.
            let _ = mapped.common.add_status(VIRTIO_STATUS_FAILED);
            let _ = reset_and_unpin(dev, mapped.common);
            return Err(err);
        }
    };
    if let Err(err) = mapped.common.add_status(VIRTIO_STATUS_DRIVER_OK) {
        quiesce(ctrl);
        return Err(err);
    }
    ctrl.live.store(true, Ordering::Release);
    Ok(geometry)
}

/// Reset the device and, once the reset is proven, release the DMA pin.
/// Returns whether the device let go of the rings; if not, the DMA stays
/// pinned.
fn reset_and_unpin(dev: u64, common: Window) -> bool {
    if reset(common).is_err() {
        return false;
    }
    // SAFETY: the device is reset, so no master transaction can touch the
    // buffers any more.
    let _ = unsafe { narf_dma_retain_on_teardown(dev, 0) };
    true
}

/// Reset a live device and, once the reset is proven, release the DMA pin.
fn quiesce(ctrl: &Controller) {
    ctrl.ready.store(false, Ordering::Release);
    if reset_and_unpin(ctrl.dev.load(Ordering::Acquire), ctrl.common()) {
        ctrl.live.store(false, Ordering::Release);
    }
}

/// `virtblk_restore`: the device was reset, and gets the features and the ring
/// that it had, up to DRIVER_OK.
fn restart(ctrl: &Controller) -> Result<(), i32> {
    let dev = ctrl.dev.load(Ordering::Relaxed);
    let common = ctrl.common();
    // SAFETY: this device's live context.
    rc(unsafe {
        narf_pci_enable(
            dev,
            PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER | PCI_CMD_INTX_DISABLE,
        )
    })?;
    // From here on the device may hold the ring addresses.
    // SAFETY: as above.
    rc(unsafe { narf_dma_retain_on_teardown(dev, 1) })?;
    ctrl.live.store(true, Ordering::Release);
    reset(common)?;
    common.add_status(VIRTIO_STATUS_ACKNOWLEDGE)?;
    common.add_status(VIRTIO_STATUS_DRIVER)?;
    set_features(common, ctrl.features.load(Ordering::Relaxed))?;
    common.w16(CC_QUEUE_SELECT, QUEUE)?;
    set_up_queue(
        dev,
        common,
        ctrl.ring.load(Ordering::Relaxed),
        ctrl.data.load(Ordering::Relaxed),
        ctrl.queue_size.load(Ordering::Relaxed) as u16,
    )?;
    common.w16(CC_QUEUE_ENABLE, 1)?;
    ctrl.avail_idx.store(0, Ordering::Relaxed);
    ctrl.used_idx.store(0, Ordering::Relaxed);
    common.add_status(VIRTIO_STATUS_DRIVER_OK)
}

/// System sleep of slot `cookie`. A disk that has stopped stays stopped. Linux
/// leaves the device alone at a shutdown, too.
extern "C" fn power(cookie: u64, event: u32, _arg: u32) -> i32 {
    let Some(ctrl) = CONTROLLERS.get(cookie as usize) else {
        return EINVAL;
    };
    match event {
        PM_SUSPEND if ctrl.ready.load(Ordering::Acquire) => {
            quiesce(ctrl);
            if ctrl.live.load(Ordering::Acquire) {
                // The device did not answer: it may be in any state.
                if restart(ctrl).is_err() {
                    log(b"virtio_blk(.ko): no reset for a sleep, disk stopped\n");
                    return EIO;
                }
                ctrl.ready.store(true, Ordering::Release);
                return EBUSY;
            }
            ctrl.asleep.store(true, Ordering::Release);
            0
        }
        PM_RESUME if ctrl.asleep.swap(false, Ordering::AcqRel) => {
            if let Err(err) = restart(ctrl) {
                quiesce(ctrl);
                log(b"virtio_blk(.ko): no restart after a sleep, disk stopped\n");
                return err;
            }
            ctrl.ready.store(true, Ordering::Release);
            0
        }
        _ => 0,
    }
}

/// Queue the fixed chain starting at `head`, kick the device and wait for
/// it to come back. Returns the status byte. Any failure after the kick
/// leaves the ring in an unknown state, so the controller stops taking
/// requests.
fn submit(ctrl: &Controller, head: u16) -> Result<u8, i32> {
    let dev = ctrl.dev.load(Ordering::Relaxed);
    let ring = ctrl.ring.load(Ordering::Relaxed);
    // A power of two (`codec::queue_size`), so slots wrap by masking.
    let mask = ctrl.queue_size.load(Ordering::Relaxed) as u16 - 1;
    let avail = ctrl.avail_idx.load(Ordering::Relaxed) as u16;
    let used = ctrl.used_idx.load(Ordering::Relaxed) as u16;

    dma_write_u16(dev, ring, codec::avail_ring_off(avail & mask), head)?;
    // Linux `virtqueue_add_split`: the chain and its ring entry are visible
    // before the index that publishes them (`virtio_wmb`).
    fence(Ordering::Release);
    let next_avail = avail.wrapping_add(1);
    dma_write_u16(dev, ring, AVAIL_IDX, next_avail)?;
    ctrl.avail_idx
        .store(u32::from(next_avail), Ordering::Relaxed);
    // Linux `virtqueue_kick_prepare_split`: the index is visible before the
    // notification (`virtio_mb`). The driver always notifies.
    fence(Ordering::SeqCst);
    let notify = Window {
        dev,
        bar: ctrl.notify_bar.load(Ordering::Relaxed),
        base: ctrl.notify_off.load(Ordering::Relaxed),
    };
    let result = notify
        .w16(0, QUEUE)
        .and_then(|()| wait_used(dev, ring, used, mask, head));
    match result {
        Ok(status) => {
            ctrl.used_idx
                .store(u32::from(used.wrapping_add(1)), Ordering::Relaxed);
            Ok(status)
        }
        Err(err) => {
            ctrl.ready.store(false, Ordering::Release);
            log(b"virtio_blk(.ko): request lost, disk stopped\n");
            Err(err)
        }
    }
}

/// Wait for `used.idx` to move past `used`, check that the element is the
/// chain at `head`, and return the status byte.
fn wait_used(dev: u64, ring: u64, used: u16, mask: u16, head: u16) -> Result<u8, i32> {
    let want = used.wrapping_add(1);
    // One request is in flight, so `used.idx` moves by exactly one and its
    // low byte names the completion.
    let mut waited = ETIMEDOUT;
    for _ in 0..REQUEST_WAITS {
        // SAFETY: `USED_IDX` is inside the live ring page.
        waited = unsafe { narf_dma_wait8(dev, ring, USED_IDX, 0xFF, want as u8, WAIT_NS) };
        if waited != ETIMEDOUT {
            break;
        }
    }
    rc(waited)?;
    // Linux `virtqueue_get_buf_ctx_split`: read the element and the data the
    // device wrote only after the index (`virtio_rmb`).
    fence(Ordering::Acquire);
    if dma_read_u16(dev, ring, USED_IDX)? != want
        || dma_read_u32(dev, ring, codec::used_elem_off(used & mask))? != u32::from(head)
    {
        return Err(EIO);
    }
    dma_read_u8(dev, ring, RING_STATUS)
}

/// `narf_blk_register` request callback. `cookie` is the controller slot.
extern "C" fn on_request(cookie: u64, request: u64, op: u32, lba: u64, count: u32) -> i32 {
    let Some(ctrl) = CONTROLLERS.get(cookie as usize) else {
        return ENODEV;
    };
    if !ctrl.ready.load(Ordering::Acquire) {
        return ENODEV;
    }
    if ctrl
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return EBUSY;
    }
    let result = match run_request(ctrl, request, op, lba, count) {
        Ok(()) => 0,
        Err(err) => err,
    };
    ctrl.busy.store(false, Ordering::Release);
    result
}

fn run_request(ctrl: &Controller, request: u64, op: u32, lba: u64, count: u32) -> Result<(), i32> {
    let geometry = Geometry {
        lba_shift: ctrl.lba_shift.load(Ordering::Relaxed),
        capacity: ctrl.capacity.load(Ordering::Relaxed),
        max_blocks: ctrl.max_blocks.load(Ordering::Relaxed),
        flags: ctrl.flags.load(Ordering::Relaxed),
    };
    let Some(plan) = codec::plan(op, lba, count, &geometry)? else {
        return Ok(());
    };
    let dev = ctrl.dev.load(Ordering::Relaxed);
    let ring = ctrl.ring.load(Ordering::Relaxed);
    let data = ctrl.data.load(Ordering::Relaxed);
    let len = plan.data_len as usize;
    if plan.request_type == VIRTIO_BLK_T_OUT {
        // SAFETY: kernel export; the kernel checks the request and DMA range.
        rc(unsafe { narf_blk_copy_in(dev, request, data, 0, 0, len) })?;
    }
    let (word0, word1) = codec::header_words(plan.request_type, plan.sector);
    dma_write_u64(dev, ring, RING_HEADER, word0)?;
    dma_write_u64(dev, ring, RING_HEADER + 8, word1)?;
    dma_write(dev, ring, RING_STATUS, &[STATUS_PENDING])?;
    if plan.head == DESC_HEADER {
        let (_, len_flags_next) = codec::desc_words(0, plan.data_len, plan.data_flags, DESC_STATUS);
        dma_write_u64(dev, ring, codec::desc_off(DESC_DATA) + 8, len_flags_next)?;
    }
    rc(codec::status_errno(submit(ctrl, plan.head)?))?;
    if plan.data_flags & VIRTQ_DESC_F_WRITE != 0 {
        // SAFETY: as above.
        rc(unsafe { narf_blk_copy_out(dev, request, data, 0, 0, len) })?;
    }
    Ok(())
}

fn reserve(dev: u64) -> Result<usize, i32> {
    if dev == 0 {
        return Err(EINVAL);
    }
    for (slot, ctrl) in CONTROLLERS.iter().enumerate() {
        match ctrl
            .dev
            .compare_exchange(0, dev, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Ok(slot),
            Err(existing) if existing == dev => return Err(EBUSY),
            Err(_) => {}
        }
    }
    Err(ENOSPC)
}

/// C-ABI probe thunk.
extern "C" fn probe_c(dev: u64, _reserved: u64) -> i32 {
    let slot = match reserve(dev) {
        Ok(slot) => slot,
        Err(err) => return err,
    };
    let Some(ctrl) = CONTROLLERS.get(slot) else {
        return ENOSPC;
    };
    let geometry = match bring_up(ctrl, dev) {
        Ok(geometry) => geometry,
        Err(err) => {
            log(b"virtio_blk(.ko): device bring-up failed\n");
            return err;
        }
    };
    ctrl.ready.store(true, Ordering::Release);

    let geometry = [
        1u64 << geometry.lba_shift,
        geometry.capacity,
        u64::from(geometry.max_blocks),
        geometry.flags,
    ];
    // `vd<letter>`: the first free name, as Linux numbers virtio disks.
    let mut name = [b'v', b'd', b'a'];
    let mut err = EEXIST;
    for index in 0..26u8 {
        let Some(next) = codec::disk_name(index) else {
            break;
        };
        name = next;
        // SAFETY: `name` and `geometry` are live locals; `on_request` stays
        // mapped until the kernel retires this module's disks at unload.
        err = unsafe {
            narf_blk_register(
                dev,
                name.as_ptr(),
                name.len(),
                geometry.as_ptr(),
                on_request as usize,
                slot as u64,
            )
        };
        if err != EEXIST {
            break;
        }
    }
    if err != 0 {
        quiesce(ctrl);
        log(b"virtio_blk(.ko): disk registration failed\n");
        return err;
    }
    // SAFETY: `power` has the callback signature and stays mapped until the
    // kernel retires this device's context.
    if unsafe { narf_register_device_pm(dev, power as usize, slot as u64) } != 0 {
        log(b"virtio_blk(.ko): no part in a system sleep\n");
    }
    log(b"virtio_blk(.ko): polled virtqueue live, registered ");
    log(&name);
    log(b"\n");
    0
}

/// Register the modern and transitional virtio-blk PCI matches through the
/// kernel ABI.
pub fn register() {
    const NAME: &[u8] = b"virtio_blk";
    for device in [VIRTIO_BLK_PCI_DEVICE, VIRTIO_BLK_PCI_DEVICE_TRANSITIONAL] {
        // SAFETY: `NAME` is 'static; `probe_c` is a valid extern "C" fn.
        unsafe {
            narf_register_pci_driver(
                NAME.as_ptr(),
                NAME.len(),
                VIRTIO_BLK_PCI_VENDOR,
                device,
                probe_c as usize,
            );
        }
    }
}

/// Module exit: reset every live device (Linux `virtblk_remove` →
/// `virtio_reset_device`) so its DMA can be released. The kernel retires
/// the disks and the bus contexts afterwards; a device whose reset does not
/// complete keeps its DMA pinned.
pub fn exit() {
    for ctrl in &CONTROLLERS {
        if ctrl.live.load(Ordering::Acquire) {
            quiesce(ctrl);
        } else {
            ctrl.ready.store(false, Ordering::Release);
        }
    }
}
