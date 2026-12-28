// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Request-queue MSI-X placement follows Linux drivers/block/virtio_blk.c
// (init_vq), at ~/git/linux ecd997b0189a.

//! virtio-blk over modern virtio-PCI transport.
//!
//! The driver shape mirrors `blk.rs` (virtio-mmio); the only
//! difference is where register reads / writes land. Probe registers
//! itself with `bus::register_pci_driver` for vendor 0x1AF4, device
//! 0x1041 (modern virtio-blk).

use core::sync::atomic::{compiler_fence, AtomicU64, AtomicUsize, Ordering};

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_interrupts::group_cpus::IrqAffinity;
use narf_io::{DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::pci::{
    discover, map_cap, VirtioCaps, VirtioPciError, VirtioRegion, CC_CONFIG_GENERATION,
    CC_DEVICE_STATUS, CC_NUM_QUEUES, CC_QUEUE_DESC, CC_QUEUE_DEVICE, CC_QUEUE_DRIVER,
    CC_QUEUE_ENABLE, CC_QUEUE_NOTIFY_OFF, CC_QUEUE_SELECT, CC_QUEUE_SIZE,
};
use crate::queue::{Virtqueue, VirtqueueLayout};
use crate::sleep::{park, unpark, wait_until, Calls, Parked, QueueSlot};
use crate::{
    VIRTIO_F_VERSION_1, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
};

// virtio-blk PCI ids (modern device 0x1042 = 0x1040 + virtio type 2),
// request types (VirtIO 1.2 §5.2.6; `VIRTIO_BLK_T_FLUSH` issued only when
// `VIRTIO_BLK_F_FLUSH` is negotiated, #841) and completion status: shared
// with `virtio_blk.ko` (`narf-drivers-virtio-blk`).
pub use narf_drivers_virtio_blk::defs::{
    VIRTIO_BLK_CFG_DISCARD_SECTOR_ALIGNMENT, VIRTIO_BLK_CFG_MAX_DISCARD_SECTORS,
    VIRTIO_BLK_CFG_MAX_SECURE_ERASE_SECTORS, VIRTIO_BLK_CFG_MAX_WRITE_ZEROES_SECTORS,
    VIRTIO_BLK_CFG_NUM_QUEUES, VIRTIO_BLK_CFG_SECURE_ERASE_SECTOR_ALIGNMENT,
    VIRTIO_BLK_CFG_TOPOLOGY_ALIGNMENT_OFFSET, VIRTIO_BLK_CFG_TOPOLOGY_MIN_IO_SIZE,
    VIRTIO_BLK_CFG_TOPOLOGY_OPT_IO_SIZE, VIRTIO_BLK_CFG_TOPOLOGY_PHYSICAL_BLOCK_EXP,
    VIRTIO_BLK_CFG_WCE, VIRTIO_BLK_CFG_WRITE_ZEROES_MAY_UNMAP,
    VIRTIO_BLK_CFG_ZONED_MAX_ACTIVE_ZONES, VIRTIO_BLK_CFG_ZONED_MAX_APPEND_SECTORS,
    VIRTIO_BLK_CFG_ZONED_MAX_OPEN_ZONES, VIRTIO_BLK_CFG_ZONED_MODEL,
    VIRTIO_BLK_CFG_ZONED_WRITE_GRANULARITY, VIRTIO_BLK_CFG_ZONED_ZONE_SECTORS,
    VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_CONFIG_WCE, VIRTIO_BLK_F_DISCARD, VIRTIO_BLK_F_FLUSH,
    VIRTIO_BLK_F_GEOMETRY, VIRTIO_BLK_F_LIFETIME, VIRTIO_BLK_F_MQ, VIRTIO_BLK_F_RO,
    VIRTIO_BLK_F_SECURE_ERASE, VIRTIO_BLK_F_SEG_MAX, VIRTIO_BLK_F_SIZE_MAX, VIRTIO_BLK_F_TOPOLOGY,
    VIRTIO_BLK_F_WRITE_ZEROES, VIRTIO_BLK_F_ZONED, VIRTIO_BLK_PCI_DEVICE, VIRTIO_BLK_PCI_VENDOR,
    VIRTIO_BLK_S_OK, VIRTIO_BLK_T_DISCARD, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_GET_LIFETIME,
    VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT, VIRTIO_BLK_T_SECURE_ERASE, VIRTIO_BLK_T_WRITE_ZEROES,
};

/// Host cap on F_MQ request queues set up (Linux bounds by CPU
/// count; NARF caps queue DMA at probe like the other classes).
pub const MAX_BLK_QUEUES: u16 = 8;

/// Negotiated virtio-blk config snapshot (#4106). Fields are zero /
/// false when their feature was not negotiated.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BlkFeatures {
    pub negotiated: u64,
    pub size_max: u32,
    pub seg_max: u32,
    pub blk_size: u32,
    pub read_only: bool,
    pub physical_block_exp: u8,
    pub alignment_offset: u8,
    pub min_io_size: u16,
    pub opt_io_size: u32,
    pub writeback: bool,
    pub num_queues: u16,
    pub zone_sectors: u32,
    pub max_open_zones: u32,
    pub max_active_zones: u32,
    pub max_append_sectors: u32,
    pub zone_write_granularity: u32,
    pub zone_model: u8,
}

impl BlkFeatures {
    /// `virtblk_read_limits`: the size of a logical block, 512 bytes unless
    /// the device says. `None` for one that no disk has
    /// (`blk_validate_block_size`).
    pub fn logical_block_size(&self) -> Option<u32> {
        let size = if self.negotiated & (1 << VIRTIO_BLK_F_BLK_SIZE) != 0 {
            self.blk_size
        } else {
            512
        };
        narf_block::is_valid_block_size(size).then_some(size)
    }

    /// The topology `VIRTIO_BLK_F_TOPOLOGY` gives in blocks of `lbs` bytes.
    /// The host never says whether its medium rotates; Linux takes it to
    /// (`.features = BLK_FEAT_ROTATIONAL`).
    pub fn topology(&self, lbs: u32) -> narf_block::BlockTopology {
        let bytes = |blocks: u32| lbs.checked_mul(blocks).unwrap_or(0);
        let per_physical = 1u32.checked_shl(self.physical_block_exp.into());
        narf_block::BlockTopology {
            physical_block_size: per_physical.map_or(0, bytes),
            io_min: bytes(self.min_io_size.into()),
            io_opt: bytes(self.opt_io_size),
            alignment_offset: bytes(self.alignment_offset.into()),
            rotational: true,
            ..Default::default()
        }
    }
}

/// Max sectors per virtio-blk read round-trip. 128 × 512 B = 64 KiB, the
/// size of one contiguous coherent payload (order-4 buddy block). Bounds
/// how much `read_sectors` transfers per submit; a fallback drops to 8
/// sectors if the 64 KiB contiguous DMA buffer can't be allocated.
/// Maximum sectors in one synchronous request. Keep the payload within one
/// 4 KiB DMA page until multi-page virtio-blk transfers have a completion
/// integration test; the 64 KiB experiment could leave QEMU without a used
/// entry during Fedora's large DSO reads.
pub const MAX_READ_SECTORS: u16 = 8;
/// Most sectors one request moves (128 KiB): the chain is one payload
/// descriptor, so this is a per-request DMA allocation bound, not a
/// device limit (`seg_max` is not negotiated).
pub const MAX_IO_SECTORS: u16 = 256;

/// A bounded configuration snapshot, not a device-completion wait. Continual
/// config changes leave capacity unknown instead of publishing a torn value.
fn stable_capacity(mut sample: impl FnMut() -> (u8, u32, u32, u8)) -> Option<u64> {
    for _ in 0..8 {
        let (before, low, high, after) = sample();
        if before == after {
            return Some(u64::from(low) | (u64::from(high) << 32));
        }
    }
    None
}

mod capacity_tests {
    use super::stable_capacity;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_blk_pci_capacity_64bit_sectors() -> TestResult {
        // Do not scale by a block-size feature or truncate the high word.
        if stable_capacity(|| (7, 0x1234_5678, 2, 7)) != Some(0x2_1234_5678)
            || stable_capacity(|| (0, 0, 0, 0)) != Some(0)
        {
            return TestResult::Fail("block capacity lost its sector units or high word");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio", smoke_blk_pci_capacity_64bit_sectors);

    fn smoke_blk_pci_capacity_resize_retry() -> TestResult {
        let mut reads = 0;
        let capacity = stable_capacity(|| {
            reads += 1;
            if reads == 1 {
                (254, u32::MAX, 2, 255) // resize crossed the two word reads
            } else {
                (255, 0, 3, 255)
            }
        });
        if capacity != Some(0x3_0000_0000) || reads != 2 {
            return TestResult::Fail("block capacity accepted a torn resize snapshot");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio", smoke_blk_pci_capacity_resize_retry);

    fn smoke_blk_pci_capacity_unstable_bounded() -> TestResult {
        let mut reads = 0;
        let capacity = stable_capacity(|| {
            reads += 1;
            (255, 0, 1, 0) // generation wrap is still a changed snapshot
        });
        if capacity.is_some() || reads != 8 {
            return TestResult::Fail("unstable block config was accepted or retried without bound");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio", smoke_blk_pci_capacity_unstable_bounded);

    fn smoke_blk_pci_sync_write_bounds() -> TestResult {
        use narf_block::{BlockDeviceSync, BlockIoError};
        let device = super::VirtioBlkBlockSync;
        if device.write(u64::MAX, 0, &[]) != Ok(())
            || device.write(0, 2, &[0; 512]) != Err(BlockIoError::BufferTooSmall)
            || device.write(u64::MAX, 1, &[0; 512]) != Err(BlockIoError::OutOfRange)
        {
            return TestResult::Fail("sync block write bounds/no-op contract changed");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio", smoke_blk_pci_sync_write_bounds);

    /// The block size comes from the device, up to 64 KiB, and its topology
    /// counts in it.
    fn smoke_blk_pci_block_size_and_topology() -> TestResult {
        use super::{BlkFeatures, VIRTIO_BLK_F_BLK_SIZE};
        let said = |blk_size: u32| BlkFeatures {
            negotiated: 1 << VIRTIO_BLK_F_BLK_SIZE,
            blk_size,
            ..Default::default()
        };
        for size in [512, 4096, 8192, 16384, 32768, 65536] {
            if said(size).logical_block_size() != Some(size) {
                return TestResult::Fail("a block size that disks have was refused");
            }
        }
        for size in [0, 3, 256, 520, 0x2_0000, 0x10_0000, u32::MAX] {
            if said(size).logical_block_size().is_some() {
                return TestResult::Fail("a block size that no disk has was accepted");
            }
        }
        let silent = BlkFeatures {
            blk_size: 8192,
            ..Default::default()
        };
        if silent.logical_block_size() != Some(512) {
            return TestResult::Fail("a block size that was not negotiated was used");
        }
        let topology = BlkFeatures {
            physical_block_exp: 2,
            alignment_offset: 1,
            min_io_size: 4,
            opt_io_size: 8,
            ..said(8192)
        }
        .topology(8192);
        if topology.physical_block_size != 32768
            || topology.alignment_offset != 8192
            || topology.io_min != 32768
            || topology.io_opt != 65536
        {
            return TestResult::Fail("the topology is not in blocks");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio", smoke_blk_pci_block_size_and_topology);
}

// Written only after a request has already failed to complete for one second,
// then read by the feature-gated fatal stall watchdog. Keeping diagnostics off
// the normal submit/poll path avoids perturbing timing-sensitive failures.
pub(crate) static STALLED_QUEUE_STATE: AtomicU64 = AtomicU64::new(0);
pub(crate) static STALLED_REQUEST: AtomicU64 = AtomicU64::new(0);

/// Last virtio-blk timeout snapshot for the fatal stall watchdog.
///
/// Returns `(sector, head, avail_idx, last_used_idx, device_used_idx,
/// num_free, status)`, or `None` if no request has crossed the stall
/// threshold ([`crate::blk_mq::STALL_REPORT_MS`]). `sector` is 0: the
/// queued request table reports by slot, not sector.
pub fn stalled_queue_snapshot() -> Option<(u64, u16, u16, u16, u16, u16, u8)> {
    let state = STALLED_QUEUE_STATE.load(Ordering::Acquire);
    if state == 0 {
        return None;
    }
    let request = STALLED_REQUEST.load(Ordering::Relaxed);
    Some((
        request >> 16,
        request as u16,
        (state >> 48) as u16,
        (state >> 32) as u16,
        (state >> 16) as u16,
        state as u16,
        (request >> 8) as u8,
    ))
}

/// Probed live virtio-blk-pci controller. Holds the live
/// register-region maps + DMA buffers for the queue + per-request
/// header/status pool.
pub struct VirtioBlkPci {
    dma: DmaDevice,
    common: VirtioRegion,
    /// Mandatory block configuration; capacity is always in 512-byte sectors.
    device_cfg: VirtioRegion,
    /// Queue 0 with its queued request table (chains, header/status
    /// slots, completion matching) — see [`crate::blk_mq`].
    mq: alloc::sync::Arc<crate::blk_mq::BlkQueue>,
    /// Extra F_MQ request queues (device queues 1..), round-robined
    /// by the synchronous paths; queue 0 stays `mq`.
    extra_mqs: alloc::vec::Vec<alloc::sync::Arc<crate::blk_mq::BlkQueue>>,
    _extra_q_bufs: alloc::vec::Vec<DmaBuffer>,
    next_queue: AtomicUsize,
    parked: IrqSafeSpinLock<Option<Parked>>,
    features: BlkFeatures,
    /// Bytes in a logical block.
    lbs: u32,
    /// DMA buffer holding the descriptor table + avail + used rings.
    _q_buf: DmaBuffer,
    /// Negotiated queue size.
    qsize: u16,
    /// IDT vector allocated for queue-0 MSI-X delivery, or `None`
    /// when the driver is running in polled mode.
    pub irq_vector: Option<u8>,
    /// Live MSI-X table, kept alive so completion-time notifications
    /// keep flowing.
    msix: Option<narf_bus::MsixTable>,
    /// True once the wire-up is done. `false` when the device
    /// rejected our feature set or the queue couldn't be sized.
    pub ready: bool,
    /// True when the device offered VIRTIO_BLK_F_FLUSH and the
    /// driver negotiated it. `flush_cache` issues T_FLUSH only
    /// then; otherwise the device has no guest-drainable cache
    /// and the write-through treatment is honest (#841).
    flush_supported: bool,
    /// Negotiated discard/write-zeroes limits (zero max =
    /// not negotiated / unusable config).
    discard: crate::blk_mq::BlkDiscardLimits,
}

impl core::fmt::Debug for VirtioBlkPci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VirtioBlkPci")
            .field("ready", &self.ready)
            .field("flush_supported", &self.flush_supported)
            .field("qsize", &self.qsize)
            .finish_non_exhaustive()
    }
}

impl VirtioBlkPci {
    /// Bring up the device on its first virtqueue. Returns Err on
    /// any spec-mandated failure.
    ///
    /// # Safety
    /// Caller owns the device's BAR window exclusively for the
    /// duration of init.
    pub unsafe fn bring_up(
        device: &BusDevice,
        _cap: &Cap<BusDeviceCap, Write>,
    ) -> Result<Self, VirtioPciError> {
        let dma = crate::pci::configure_dma(device)?;
        // 1. Walk the cap list.
        // SAFETY: bounded walk against identity-mapped cfg.
        let caps: VirtioCaps = unsafe { discover(device) }?;

        // 2. Map the regions we need.
        // SAFETY: caller-asserted.
        let common = unsafe { map_cap(device, &caps.common) }?;
        // SAFETY: same.
        let notify = unsafe { map_cap(device, &caps.notify) }?;
        let notify_off_multiplier = caps.notify.notify_off_multiplier;
        let device_cap = caps
            .device_cfg
            .as_ref()
            .ok_or(VirtioPciError::NoVendorCap)?;
        // SAFETY: caller owns the device; map_cap validates the BAR window.
        let device_cfg = unsafe { map_cap(device, device_cap) }?;
        if device_cfg.length < 8 || common.length <= CC_CONFIG_GENERATION {
            return Err(VirtioPciError::InvalidArgument);
        }

        // 3-5. Shared transport bring-up (#4102): reset+wait,
        // ACK/DRIVER, VERSION_1 + ACCESS_PLATFORM + EVENT_IDX when
        // offered, plus every class feature we implement (#4106) —
        // size/seg limits, geometry, RO, blk_size, topology,
        // config-WCE, MQ, lifetime, secure-erase and zoned
        // characteristics (zone ops are refused by name below
        // until a zoned block layer exists; the characteristics
        // are decoded and exposed, as Linux exposes them via
        // queue limits only under CONFIG_BLK_DEV_ZONED). Without
        // FLUSH the SyncBlock advertisement would be a lie (#841);
        // FEATURES_OK verified, FAILED on rejection.
        // SAFETY: caller-owned device.
        let negotiated = unsafe {
            crate::pci::bring_up(
                &common,
                (1u64 << VIRTIO_BLK_F_SIZE_MAX)
                    | (1u64 << VIRTIO_BLK_F_SEG_MAX)
                    | (1u64 << VIRTIO_BLK_F_GEOMETRY)
                    | (1u64 << VIRTIO_BLK_F_RO)
                    | (1u64 << VIRTIO_BLK_F_BLK_SIZE)
                    | (1u64 << VIRTIO_BLK_F_FLUSH)
                    | (1u64 << VIRTIO_BLK_F_TOPOLOGY)
                    | (1u64 << VIRTIO_BLK_F_CONFIG_WCE)
                    | (1u64 << VIRTIO_BLK_F_MQ)
                    | (1u64 << VIRTIO_BLK_F_DISCARD)
                    | (1u64 << VIRTIO_BLK_F_WRITE_ZEROES)
                    | (1u64 << VIRTIO_BLK_F_LIFETIME)
                    | (1u64 << VIRTIO_BLK_F_SECURE_ERASE)
                    | (1u64 << VIRTIO_BLK_F_ZONED),
            )
        }?;
        let flush_supported = negotiated & (1u64 << VIRTIO_BLK_F_FLUSH) != 0;
        let discard_offered = negotiated & (1u64 << VIRTIO_BLK_F_DISCARD) != 0;
        let write_zeroes_offered = negotiated & (1u64 << VIRTIO_BLK_F_WRITE_ZEROES) != 0;
        // Discard/write-zeroes limits (§5.2.4), read only when
        // negotiated and the config region covers the fields;
        // a short region or zero max leaves the op unsupported.
        let cfg32 = |off: u64| -> u32 {
            if device_cfg.length >= off + 4 {
                // SAFETY: bounds checked against mapped length.
                unsafe { device_cfg.read32(off) }
            } else {
                0
            }
        };
        let discard = crate::blk_mq::BlkDiscardLimits {
            max_discard_sectors: if discard_offered {
                cfg32(VIRTIO_BLK_CFG_MAX_DISCARD_SECTORS)
            } else {
                0
            },
            discard_alignment_sectors: if discard_offered {
                cfg32(VIRTIO_BLK_CFG_DISCARD_SECTOR_ALIGNMENT)
            } else {
                0
            },
            max_write_zeroes_sectors: if write_zeroes_offered {
                cfg32(VIRTIO_BLK_CFG_MAX_WRITE_ZEROES_SECTORS)
            } else {
                0
            },
            write_zeroes_may_unmap: write_zeroes_offered
                && device_cfg.length > VIRTIO_BLK_CFG_WRITE_ZEROES_MAY_UNMAP
                // SAFETY: bounds checked against mapped length.
                && unsafe { device_cfg.read8(VIRTIO_BLK_CFG_WRITE_ZEROES_MAY_UNMAP) } != 0,
            max_secure_erase_sectors: if negotiated & (1u64 << VIRTIO_BLK_F_SECURE_ERASE) != 0 {
                cfg32(VIRTIO_BLK_CFG_MAX_SECURE_ERASE_SECTORS)
            } else {
                0
            },
            secure_erase_alignment_sectors: if negotiated & (1u64 << VIRTIO_BLK_F_SECURE_ERASE) != 0
            {
                cfg32(VIRTIO_BLK_CFG_SECURE_ERASE_SECTOR_ALIGNMENT)
            } else {
                0
            },
        };
        let cfg8 = |off: u64| -> u8 {
            if device_cfg.length > off {
                // SAFETY: bounds checked against mapped length.
                unsafe { device_cfg.read8(off) }
            } else {
                0
            }
        };
        let cfg16 = |off: u64| -> u16 {
            if device_cfg.length >= off + 2 {
                // SAFETY: bounds checked against mapped length.
                unsafe { device_cfg.read16(off) }
            } else {
                0
            }
        };
        let has = |bit: u64| negotiated & (1u64 << bit) != 0;
        let features = BlkFeatures {
            negotiated,
            size_max: if has(VIRTIO_BLK_F_SIZE_MAX) {
                cfg32(8)
            } else {
                0
            },
            seg_max: if has(VIRTIO_BLK_F_SEG_MAX) {
                cfg32(12)
            } else {
                0
            },
            blk_size: if has(VIRTIO_BLK_F_BLK_SIZE) {
                cfg32(20)
            } else {
                0
            },
            read_only: has(VIRTIO_BLK_F_RO),
            physical_block_exp: if has(VIRTIO_BLK_F_TOPOLOGY) {
                cfg8(VIRTIO_BLK_CFG_TOPOLOGY_PHYSICAL_BLOCK_EXP)
            } else {
                0
            },
            alignment_offset: if has(VIRTIO_BLK_F_TOPOLOGY) {
                cfg8(VIRTIO_BLK_CFG_TOPOLOGY_ALIGNMENT_OFFSET)
            } else {
                0
            },
            min_io_size: if has(VIRTIO_BLK_F_TOPOLOGY) {
                cfg16(VIRTIO_BLK_CFG_TOPOLOGY_MIN_IO_SIZE)
            } else {
                0
            },
            opt_io_size: if has(VIRTIO_BLK_F_TOPOLOGY) {
                cfg32(VIRTIO_BLK_CFG_TOPOLOGY_OPT_IO_SIZE)
            } else {
                0
            },
            writeback: has(VIRTIO_BLK_F_CONFIG_WCE) && cfg8(VIRTIO_BLK_CFG_WCE) != 0,
            num_queues: if has(VIRTIO_BLK_F_MQ) {
                cfg16(VIRTIO_BLK_CFG_NUM_QUEUES)
            } else {
                1
            },
            zone_sectors: if has(VIRTIO_BLK_F_ZONED) {
                cfg32(VIRTIO_BLK_CFG_ZONED_ZONE_SECTORS)
            } else {
                0
            },
            max_open_zones: if has(VIRTIO_BLK_F_ZONED) {
                cfg32(VIRTIO_BLK_CFG_ZONED_MAX_OPEN_ZONES)
            } else {
                0
            },
            max_active_zones: if has(VIRTIO_BLK_F_ZONED) {
                cfg32(VIRTIO_BLK_CFG_ZONED_MAX_ACTIVE_ZONES)
            } else {
                0
            },
            max_append_sectors: if has(VIRTIO_BLK_F_ZONED) {
                cfg32(VIRTIO_BLK_CFG_ZONED_MAX_APPEND_SECTORS)
            } else {
                0
            },
            zone_write_granularity: if has(VIRTIO_BLK_F_ZONED) {
                cfg32(VIRTIO_BLK_CFG_ZONED_WRITE_GRANULARITY)
            } else {
                0
            },
            zone_model: if has(VIRTIO_BLK_F_ZONED) {
                cfg8(VIRTIO_BLK_CFG_ZONED_MODEL)
            } else {
                0
            },
        };

        let Some(lbs) = features.logical_block_size() else {
            // `blk_validate_limits`.
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "Invalid logical block size ({})",
                features.blk_size
            );
            return Err(VirtioPciError::InvalidArgument);
        };

        // 6. Queue 0 setup.
        // SAFETY: same.
        let n_q = unsafe { common.read16(CC_NUM_QUEUES) };
        if n_q == 0 {
            return Err(VirtioPciError::NoQueues);
        }
        // SAFETY: queue_select=0; queue_size returns max for q0.
        let qsize_max = unsafe {
            common.write16(CC_QUEUE_SELECT, 0);
            common.read16(CC_QUEUE_SIZE)
        };
        if qsize_max == 0 {
            return Err(VirtioPciError::QueueTooSmall);
        }
        let qsize = qsize_max.min(64).next_power_of_two() / 2;
        let qsize = if qsize == 0 { 4 } else { qsize.min(qsize_max) };

        // Allocate the queue backing page.
        let q_buf = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let q_phys = q_buf.dma_addr().raw();
        let layout = VirtqueueLayout::new(qsize, q_phys).ok_or(VirtioPciError::QueueTooSmall)?;

        // Program queue addresses. Use the 64-bit split-write helper.
        // SAFETY: identity-mapped MMIO.
        unsafe {
            common.write16(CC_QUEUE_SIZE, qsize);
            common.write64_split(CC_QUEUE_DESC, layout.desc_table);
            common.write64_split(CC_QUEUE_DRIVER, layout.avail_ring);
            common.write64_split(CC_QUEUE_DEVICE, layout.used_ring);
        }
        // SAFETY: same.
        let queue_notify_off = unsafe { common.read16(CC_QUEUE_NOTIFY_OFF) };
        // SAFETY: same.
        unsafe {
            common.write16(CC_QUEUE_ENABLE, 1);
        }

        // 6b. F_MQ extra request queues: config num_queues clamped
        // to the transport queue count and the host cap, using the
        // pure clamp decision in blk.rs. A queue that cannot be
        // sized stops the extras (queue 0 remains usable).
        let want_queues = crate::blk::blk_mq_queue_count(
            has(VIRTIO_BLK_F_MQ),
            features.num_queues,
            MAX_BLK_QUEUES as usize,
        )
        .min(n_q as usize);
        let mut extra_raw: alloc::vec::Vec<(u16, u16, VirtqueueLayout, DmaBuffer, u16)> =
            alloc::vec::Vec::new();
        for idx in 1..want_queues as u16 {
            // SAFETY: queue_select=idx; queue_size returns its max.
            let qmax = unsafe {
                common.write16(CC_QUEUE_SELECT, idx);
                common.read16(CC_QUEUE_SIZE)
            };
            if qmax == 0 {
                break;
            }
            let qs = qsize.min(qmax);
            let buf = match narf_io::dma_alloc_coherent(&dma, 4096, DomainId::DRIVER_1) {
                Ok(b) => b,
                Err(_) => break,
            };
            let Some(lay) = VirtqueueLayout::new(qs, buf.dma_addr().raw()) else {
                break;
            };
            // SAFETY: identity-mapped MMIO, queue idx selected.
            let nof = unsafe {
                common.write16(CC_QUEUE_SIZE, qs);
                common.write64_split(CC_QUEUE_DESC, lay.desc_table);
                common.write64_split(CC_QUEUE_DRIVER, lay.avail_ring);
                common.write64_split(CC_QUEUE_DEVICE, lay.used_ring);
                let nof = common.read16(CC_QUEUE_NOTIFY_OFF);
                common.write16(CC_QUEUE_ENABLE, 1);
                nof
            };
            extra_raw.push((idx, qs, lay, buf, nof));
        }

        // 7. DRIVER_OK.
        // SAFETY: same.
        unsafe {
            common.write8(
                CC_DEVICE_STATUS,
                (VIRTIO_STATUS_ACKNOWLEDGE
                    | VIRTIO_STATUS_DRIVER
                    | VIRTIO_STATUS_FEATURES_OK
                    | VIRTIO_STATUS_DRIVER_OK) as u8,
            );
        }

        // 8. Per-request header/status slots: one per chain the queue can
        //    hold (three descriptors each), 64 bytes per slot.
        let slots = (qsize / 3).max(1) as usize;
        let pool = narf_io::dma_alloc_coherent(
            &dma,
            (slots * crate::blk_mq::SLOT_BYTES).max(4096),
            DomainId::DRIVER_1,
        )
        .map_err(|_| VirtioPciError::BarMapFailed)?;

        // SAFETY: Virtqueue::new wipes the layout regions; the
        // backing pages may be recycled (alloc_frame doesn't zero).
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let mut queue = unsafe { Virtqueue::new(layout) };
        queue.set_event_idx(negotiated & (1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX) != 0);
        let notify_off = (queue_notify_off as u64) * (notify_off_multiplier as u64);
        let mq = crate::blk_mq::BlkQueue::new(queue, qsize, notify, notify_off, pool);
        let mut extra_mqs = alloc::vec::Vec::new();
        let mut extra_q_bufs = alloc::vec::Vec::new();
        for (idx, qs, lay, buf, nof) in extra_raw {
            let epool = narf_io::dma_alloc_coherent(
                &dma,
                (((qs / 3).max(1) as usize) * crate::blk_mq::SLOT_BYTES).max(4096),
                DomainId::DRIVER_1,
            )
            .map_err(|_| VirtioPciError::BarMapFailed)?;
            // SAFETY: caller-owned notify cap, remapped per queue.
            let enotify = unsafe { map_cap(device, &caps.notify) }?;
            // SAFETY: coherent queue page, exclusively owned.
            let mut eq = unsafe { Virtqueue::new(lay) };
            eq.set_event_idx(negotiated & (1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX) != 0);
            let emq = crate::blk_mq::BlkQueue::new(
                eq,
                qs,
                enotify,
                (nof as u64) * (notify_off_multiplier as u64),
                epool,
            );
            emq.set_queue_idx(idx);
            extra_mqs.push(emq);
            extra_q_bufs.push(buf);
        }

        Ok(Self {
            dma,
            common,
            device_cfg,
            mq,
            extra_mqs,
            _extra_q_bufs: extra_q_bufs,
            next_queue: AtomicUsize::new(0),
            parked: IrqSafeSpinLock::new(None),
            features,
            lbs,
            _q_buf: q_buf,
            qsize,
            irq_vector: None,
            msix: None,
            ready: true,
            flush_supported,
            discard,
        })
    }

    fn queues(&self) -> impl Iterator<Item = &alloc::sync::Arc<crate::blk_mq::BlkQueue>> {
        core::iter::once(&self.mq).chain(&self.extra_mqs)
    }

    fn slots(&self) -> alloc::vec::Vec<(u16, &QueueSlot)> {
        self.queues()
            .map(|q| (q.queue_idx(), q.virtqueue()))
            .collect()
    }

    /// `virtblk_freeze`, after the requests in progress. A new one waits.
    pub(crate) fn freeze(&self) -> Result<(), VirtioPciError> {
        self.queues().for_each(|q| q.quiesce());
        let idle = wait_until(
            || self.queues().all(|q| q.is_idle()),
            narf_time::Deadline::after_ms(crate::blk_mq::STALL_REPORT_MS),
        );
        let parked = if idle {
            // SAFETY: the driver owns the device, which has no request.
            unsafe { park(&self.common, &self.slots()) }
        } else {
            Err(VirtioPciError::CompletionTimeout)
        };
        match parked {
            Ok(parked) => {
                *self.parked.lock() = Some(parked);
                Ok(())
            }
            Err(error) => {
                self.queues().for_each(|q| q.unquiesce());
                Err(error)
            }
        }
    }

    /// `virtblk_restore`. On an error a request gets an error, too.
    pub(crate) fn restore(&self) -> Result<(), VirtioPciError> {
        let Some(parked) = self.parked.lock().take() else {
            return Ok(());
        };
        // SAFETY: the driver owns the device and the queue memory.
        let started = unsafe {
            unpark(
                &self.common,
                self.features.negotiated,
                parked,
                &self.slots(),
            )
        };
        self.queues().for_each(|q| q.unquiesce());
        started
    }

    /// VirtIO 1.2 §5.2.4: the first little-endian u64 in block config is
    /// capacity in 512-byte sectors, independent of optional block-size fields.
    /// Bracket both halves with config_generation so a resize cannot tear it.
    fn capacity_sectors(&self) -> u64 {
        stable_capacity(|| {
            // SAFETY: bring_up checks the generation byte and both capacity
            // halves fit their mapped regions; the installed request gate
            // keeps the controller reference exclusive during this read.
            unsafe {
                let before = self.common.read8(CC_CONFIG_GENERATION);
                let low = self.device_cfg.read32(0);
                let high = self.device_cfg.read32(4);
                compiler_fence(Ordering::Acquire);
                let after = self.common.read8(CC_CONFIG_GENERATION);
                (before, low, high, after)
            }
        })
        .unwrap_or(0)
    }

    /// Switch the controller to MSI-X-driven completion. Walks the
    /// MSI-X cap, allocates an IDT vector, activates MSI-X table
    /// entry 0 with the request queue's managed affinity, flips global
    /// enable, then writes `queue_msix_vector = 0` so the device
    /// delivers MSI-X vector 0 on used-ring activity.
    ///
    /// After this call, completion is observed via
    /// `narf_interrupts::wait_for_irq(self.irq_vector.unwrap())`.
    ///
    /// # Safety
    /// Caller owns the device's BAR + cfg-space exclusively.
    pub unsafe fn enable_msix(
        &mut self,
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<u8, VirtioPciError> {
        // 1. Walk MSI-X cap.
        let mut table =
            narf_bus::msix::enable_msix(cap, device).map_err(|_| VirtioPciError::BarMapFailed)?;
        // 2. Alloc IDT vector + reserve table slot 0.
        let v = narf_interrupts::vector::alloc().map_err(|_| VirtioPciError::BarMapFailed)?;
        let _ = table.alloc_vector().ok_or(VirtioPciError::BarMapFailed)?;
        // 3. Activate slot 0 as Linux places the request queue's vector:
        //    `init_vq` passes `struct irq_affinity desc = { 0, }` to
        //    `virtio_find_vqs`, so the vector is managed, spread with the
        //    config vector as the pre-vector (`vp_request_msix_vectors`).
        //    This driver runs one request queue; the interrupt core picks
        //    the CPU from its mask.
        let masks = crate::pci::vp_vq_affinity(Some(IrqAffinity::default()), 1);
        let desc = masks.as_ref().and_then(|m| m.first());
        // SAFETY: caller-authority, exclusive ownership.
        let _ = unsafe { table.activate_vector(0, v, desc) }
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        // SAFETY: same.
        unsafe { table.enable() }.map_err(|_| VirtioPciError::BarMapFailed)?;
        // 4. Tell the device which MSI-X vector queue 0 should fire.
        //    Common Cfg `queue_select=0` was already written during
        //    bring_up; re-write to be safe + then queue_msix_vector.
        // SAFETY: identity-mapped MMIO common-cfg region.
        unsafe {
            self.common.write16(CC_QUEUE_SELECT, 0);
            self.common.write16(crate::pci::CC_QUEUE_MSIX_VECTOR, 0);
        }
        // The device may write VIRTIO_MSI_NO_VECTOR (0xFFFF) back if
        // it couldn't accept the binding. Re-read to verify.
        // SAFETY: same.
        let actual = unsafe { self.common.read16(crate::pci::CC_QUEUE_MSIX_VECTOR) };
        if actual != 0 {
            return Err(VirtioPciError::BarMapFailed);
        }
        self.irq_vector = Some(v);
        self.msix = Some(table);
        // Completions are reaped in the handler from now on (and still by
        // any waiter that looks first).
        self.mq.install_isr(v);
        Ok(v)
    }

    /// Issue a single 512-byte write at `sector`.
    pub fn write_sector(&self, sector: u64, data: &[u8; 512]) -> Result<(), VirtioPciError> {
        self.write_sectors(sector, data)
    }

    /// The queued request table (see [`crate::blk_mq`]).
    pub fn mq(&self) -> &alloc::sync::Arc<crate::blk_mq::BlkQueue> {
        &self.mq
    }

    /// Write a contiguous sector range with one descriptor chain. In
    /// particular, a filesystem metadata node must not be split into
    /// separate 512-byte commands. The request's own DMA payload stays
    /// pinned until the device completes it; the wait holds no lock and
    /// shares the queue with every other request in flight.
    pub fn write_sectors(&self, sector: u64, data: &[u8]) -> Result<(), VirtioPciError> {
        if data.is_empty() || data.len() % 512 != 0 || data.len() > MAX_IO_SECTORS as usize * 512 {
            return Err(VirtioPciError::QueueTooSmall);
        }
        let payload = narf_io::dma_alloc_coherent(&self.dma, data.len(), DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        // SAFETY: the fresh DMA allocation covers data.len() bytes, cannot
        // overlap the caller's live slice, and stays pinned by the request
        // until completion.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), payload.cpu_mut_ptr::<u8>(), data.len());
        }
        compiler_fence(Ordering::Release);
        if self.features.read_only {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let status = crate::blk_mq::submit_sync(
            self.next_mq(),
            crate::blk_mq::BlkOp::Write,
            sector,
            Some(alloc::sync::Arc::new(payload)),
            data.len(),
        )?;
        crate::blk_mq::ok(status)
    }

    /// Whether VIRTIO_BLK_F_FLUSH was negotiated at probe time.
    /// The sync wrapper reports it as `volatile_cache` so the
    /// advertisement always matches what `flush_cache` can do (#841).
    pub fn flush_supported(&self) -> bool {
        self.flush_supported
    }

    /// Negotiated discard/write-zeroes limits.
    pub fn discard_limits(&self) -> crate::blk_mq::BlkDiscardLimits {
        self.discard
    }

    /// Negotiated feature/config snapshot (#4106).
    pub fn features(&self) -> BlkFeatures {
        self.features
    }

    /// Bytes in a logical block; the device itself counts in sectors of 512.
    pub fn lbs(&self) -> u32 {
        self.lbs
    }

    /// Number of request queues set up (1 without F_MQ).
    pub fn queue_count(&self) -> usize {
        1 + self.extra_mqs.len()
    }

    /// Next request queue, round-robin across F_MQ queues.
    pub fn next_mq(&self) -> &alloc::sync::Arc<crate::blk_mq::BlkQueue> {
        let n = self.queue_count();
        if n == 1 {
            return &self.mq;
        }
        let i = self.next_queue.fetch_add(1, Ordering::Relaxed) % n;
        if i == 0 {
            &self.mq
        } else {
            &self.extra_mqs[i - 1]
        }
    }

    /// Secure-erase `[sector, sector+sectors)` in chunks of the
    /// negotiated max. Refused when F_SECURE_ERASE was not
    /// negotiated or the device is read-only.
    pub fn secure_erase(&self, sector: u64, sectors: u64) -> Result<(), VirtioPciError> {
        let max = self.discard.max_secure_erase_sectors;
        if max == 0 || self.features.read_only {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        for (at, n) in crate::blk_mq::discard_chunks(sector, sectors, max) {
            let status = crate::blk_mq::submit_sync(
                self.next_mq(),
                crate::blk_mq::BlkOp::SecureErase,
                at,
                None,
                n as usize,
            )?;
            crate::blk_mq::ok(status)?;
        }
        Ok(())
    }

    /// Storage lifetime data (`VIRTIO_BLK_T_GET_LIFETIME`) into
    /// `out`; refused when F_LIFETIME was not negotiated.
    pub fn get_lifetime(&self, out: &mut [u8]) -> Result<(), VirtioPciError> {
        if self.features.negotiated & (1u64 << VIRTIO_BLK_F_LIFETIME) == 0 || out.is_empty() {
            return Err(VirtioPciError::DeviceRejectedFeatures);
        }
        let payload = narf_io::dma_alloc_coherent(&self.dma, out.len(), DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let payload = alloc::sync::Arc::new(payload);
        let status = crate::blk_mq::submit_sync(
            self.next_mq(),
            crate::blk_mq::BlkOp::GetLifetime,
            0,
            Some(alloc::sync::Arc::clone(&payload)),
            out.len(),
        )?;
        crate::blk_mq::ok(status)?;
        compiler_fence(Ordering::Acquire);
        // SAFETY: live coherent buffer the device finished writing.
        unsafe {
            core::ptr::copy_nonoverlapping(payload.cpu_ptr::<u8>(), out.as_mut_ptr(), out.len());
        }
        Ok(())
    }

    /// Drain the device's volatile write cache with a
    /// VIRTIO_BLK_T_FLUSH request (VirtIO 1.2 §5.2.6): a header-only
    /// chain, no payload. Returns Ok(()) without touching the
    /// device when flush was not negotiated — the device then has
    /// no guest-drainable cache and the write-through treatment is
    /// honest. A device status other than S_OK maps to an error:
    /// a flush that did not happen must surface, never report
    /// success (#841).
    pub fn flush_cache(&self) -> Result<(), VirtioPciError> {
        if !self.flush_supported {
            return Ok(());
        }
        let status =
            crate::blk_mq::submit_sync(self.next_mq(), crate::blk_mq::BlkOp::Flush, 0, None, 0)?;
        crate::blk_mq::ok(status)
    }

    /// Issue a single 512-byte read at `sector` and copy the result
    /// into `out`.
    pub fn read_sector(&self, sector: u64, out: &mut [u8; 512]) -> Result<(), VirtioPciError> {
        self.read_sectors(sector, 1, out)
    }

    /// Read `count` sectors (at most [`MAX_IO_SECTORS`]) at `sector` into
    /// `out` with one descriptor chain.
    pub fn read_sectors(
        &self,
        sector: u64,
        count: u16,
        out: &mut [u8],
    ) -> Result<(), VirtioPciError> {
        let count = count.clamp(1, MAX_IO_SECTORS);
        let bytes = count as usize * 512;
        if out.len() < bytes {
            return Err(VirtioPciError::QueueTooSmall);
        }
        let payload = narf_io::dma_alloc_coherent(&self.dma, bytes, DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::BarMapFailed)?;
        let payload = alloc::sync::Arc::new(payload);
        let status = crate::blk_mq::submit_sync(
            self.next_mq(),
            crate::blk_mq::BlkOp::Read,
            sector,
            Some(alloc::sync::Arc::clone(&payload)),
            bytes,
        )?;
        crate::blk_mq::ok(status)?;
        // The completion made the device's writes visible; fence so the
        // bulk copy cannot be hoisted above it.
        compiler_fence(Ordering::Acquire);
        // SAFETY: a live coherent buffer of `bytes` bytes, separately
        // allocated so it cannot overlap `out`.
        unsafe {
            core::ptr::copy_nonoverlapping(payload.cpu_ptr::<u8>(), out.as_mut_ptr(), bytes);
        }
        Ok(())
    }

    /// Negotiated queue size.
    pub fn queue_size(&self) -> u16 {
        self.qsize
    }

    /// IRQ-driven variant of `read_sector`: the same queued request, whose
    /// wait parks on the queue's MSI-X vector when one is bound (and polls
    /// the used ring otherwise).
    pub fn read_sector_irq(&self, sector: u64, out: &mut [u8; 512]) -> Result<(), VirtioPciError> {
        self.read_sectors(sector, 1, out)
    }
}

/// Async, IRQ-driven 512-byte read from `sector`: one queued request on
/// the singleton controller, awaited beside every other request in flight.
pub async fn read_sector_irq_async(sector: u64) -> Result<[u8; 512], VirtioPciError> {
    let (mq, dma) = {
        let (_gate, c) = probed_device().ok_or(VirtioPciError::NoQueues)?;
        (alloc::sync::Arc::clone(c.mq()), c.dma.clone())
    };
    let payload = alloc::sync::Arc::new(
        narf_io::dma_alloc_coherent(&dma, 512, DomainId::DRIVER_1)
            .map_err(|_| VirtioPciError::BarMapFailed)?,
    );
    let status = crate::blk_mq::submit_async(
        mq,
        crate::blk_mq::BlkOp::Read,
        sector,
        Some(alloc::sync::Arc::clone(&payload)),
        512,
    )
    .await?;
    crate::blk_mq::ok(status)?;
    compiler_fence(Ordering::Acquire);
    let mut out = [0u8; 512];
    // SAFETY: a live 512-byte coherent buffer the device finished writing.
    unsafe {
        core::ptr::copy_nonoverlapping(payload.cpu_ptr::<u8>(), out.as_mut_ptr(), 512);
    }
    Ok(out)
}

/// Async, IRQ-driven 512-byte write to `sector`. Mirrors
/// [`read_sector_irq_async`].
pub async fn write_sector_irq_async(sector: u64, data: [u8; 512]) -> Result<(), VirtioPciError> {
    let (mq, dma) = {
        let (_gate, c) = probed_device().ok_or(VirtioPciError::NoQueues)?;
        (alloc::sync::Arc::clone(c.mq()), c.dma.clone())
    };
    let payload = narf_io::dma_alloc_coherent(&dma, 512, DomainId::DRIVER_1)
        .map_err(|_| VirtioPciError::BarMapFailed)?;
    // SAFETY: fresh 512-byte coherent buffer, pinned by the request.
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr(), payload.cpu_mut_ptr::<u8>(), 512);
    }
    compiler_fence(Ordering::Release);
    let status = crate::blk_mq::submit_async(
        mq,
        crate::blk_mq::BlkOp::Write,
        sector,
        Some(alloc::sync::Arc::new(payload)),
        512,
    )
    .await?;
    crate::blk_mq::ok(status)
}

// ── Driver-match registration ────────────────────────────────────────

/// Sync wrapper that lets the kernel's block registry address
/// virtio-blk uniformly with NVMe + AHCI. Wraps the singleton
/// CONTROLLER. Reads / writes go through the polled
/// `read_sector` / `write_sector` paths.
#[derive(Debug)]
pub struct VirtioBlkBlockSync;

/// The device's sector where `n_blocks` blocks of `lbs` bytes at `lba` start.
fn first_sector(lba: u64, n_blocks: u16, lbs: u32) -> Result<u64, narf_block::BlockIoError> {
    let scale = u64::from(lbs / 512);
    lba.checked_add(n_blocks.into())
        .and_then(|end| end.checked_mul(scale))
        .map(|_| lba * scale)
        .ok_or(narf_block::BlockIoError::OutOfRange)
}

impl narf_block::BlockDeviceSync for VirtioBlkBlockSync {
    fn lba_size(&self) -> u32 {
        probed_device_ref().map_or(512, VirtioBlkPci::lbs)
    }
    /// What F_TOPOLOGY says when it is negotiated (#4106).
    /// Discard/write-zeroes limits report exactly what was negotiated.
    fn topology(&self) -> narf_block::BlockTopology {
        let (features, d) = probed_device_ref()
            .map(|dev| (dev.features(), dev.discard_limits()))
            .unwrap_or_default();
        narf_block::BlockTopology {
            max_discard_sectors: d.max_discard_sectors,
            discard_granularity: d.discard_alignment_sectors.saturating_mul(512),
            max_write_zeroes_sectors: d.max_write_zeroes_sectors,
            ..features.topology(self.lba_size())
        }
    }
    fn supports_trim(&self) -> bool {
        probed_device_ref().is_some_and(|dev| dev.discard_limits().max_discard_sectors > 0)
    }
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), narf_block::BlockIoError> {
        let dev = probed_device_ref().ok_or(narf_block::BlockIoError::DeviceRemoved)?;
        let scale = dev.lbs() / 512;
        let max = dev.discard_limits().max_discard_sectors;
        let max = max - max % scale;
        if max == 0 {
            return Err(narf_block::BlockIoError::DriverError);
        }
        let sectors = |blocks: u64| {
            blocks
                .checked_mul(scale.into())
                .ok_or(narf_block::BlockIoError::OutOfRange)
        };
        let (first, count) = (sectors(lba)?, sectors(n_blocks)?);
        for (at, n) in crate::blk_mq::discard_chunks(first, count, max) {
            let status = crate::blk_mq::submit_sync(
                dev.mq(),
                crate::blk_mq::BlkOp::Discard,
                at,
                None,
                n as usize,
            )
            .map_err(|_| narf_block::BlockIoError::DriverError)?;
            if status != VIRTIO_BLK_S_OK {
                return Err(narf_block::BlockIoError::DriverError);
            }
        }
        Ok(())
    }
    fn capacity(&self) -> u64 {
        probed_device()
            .map(|(_gate, device)| device.capacity_sectors() / u64::from(device.lbs() / 512))
            .unwrap_or(0)
    }
    fn read(
        &self,
        lba: u64,
        n_blocks: u16,
        out: &mut [u8],
    ) -> Result<(), narf_block::BlockIoError> {
        if n_blocks == 0 {
            return Ok(());
        }
        let lbs = self.lba_size();
        let out = out
            .get_mut(..n_blocks as usize * lbs as usize)
            .ok_or(narf_block::BlockIoError::BufferTooSmall)?;
        let mut sector = first_sector(lba, n_blocks, lbs)?;
        // The gate is held only to reach the device; the transfer itself
        // waits on its own queued request, beside everyone else's.
        let dev = probed_device_ref().ok_or(narf_block::BlockIoError::DeviceRemoved)?;
        // Whole blocks: the most one request moves is a multiple of any.
        for piece in out.chunks_mut(MAX_IO_SECTORS as usize * 512) {
            let sectors = (piece.len() / 512) as u16;
            dev.read_sectors(sector, sectors, piece)
                .map_err(|_| narf_block::BlockIoError::DriverError)?;
            sector += u64::from(sectors);
        }
        Ok(())
    }
    /// The queued request path (see [`crate::blk_mq`]): what `SyncBlock`
    /// submits through, many requests in flight at once.
    fn queue(&self) -> Option<alloc::sync::Arc<dyn narf_block::BlockQueue>> {
        probed_device_ref().map(|dev| {
            alloc::sync::Arc::new(crate::blk_mq::VirtioBlkQueue::new(
                alloc::sync::Arc::clone(dev.mq()),
                dev.flush_supported(),
                dev.discard_limits(),
                dev.lbs(),
            )) as alloc::sync::Arc<dyn narf_block::BlockQueue>
        })
    }
    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), narf_block::BlockIoError> {
        if n_blocks == 0 {
            return Ok(());
        }
        let lbs = self.lba_size();
        let data = data
            .get(..n_blocks as usize * lbs as usize)
            .ok_or(narf_block::BlockIoError::BufferTooSmall)?;
        let mut sector = first_sector(lba, n_blocks, lbs)?;
        let dev = probed_device_ref().ok_or(narf_block::BlockIoError::DeviceRemoved)?;
        for piece in data.chunks(MAX_IO_SECTORS as usize * 512) {
            dev.write_sectors(sector, piece)
                .map_err(|_| narf_block::BlockIoError::DriverError)?;
            sector += (piece.len() / 512) as u64;
        }
        Ok(())
    }
    /// Drain the device write cache via T_FLUSH when negotiated
    /// (#841). A failed flush surfaces as `DriverError`, never as
    /// silent success — the SyncBlock Flush advertisement is only
    /// honest if this is real.
    fn flush(&self) -> Result<(), narf_block::BlockIoError> {
        let dev = probed_device_ref().ok_or(narf_block::BlockIoError::DeviceRemoved)?;
        dev.flush_cache()
            .map_err(|_| narf_block::BlockIoError::DriverError)
    }
    /// Real exactly when F_FLUSH was negotiated: then `flush`
    /// issues T_FLUSH; without it the device has no
    /// guest-drainable cache, `capabilities` reports write-through
    /// and the no-op flush is honest (#841).
    fn has_real_flush(&self) -> bool {
        probed_device()
            .map(|(_gate, dev)| dev.flush_supported())
            .unwrap_or(false)
    }
    /// `volatile_cache` tracks negotiation exactly: a device that
    /// offered F_FLUSH may cache writes, and `flush` drains it; a
    /// device that did not offer it has no guest-drainable cache,
    /// so the write-through treatment is honest. `fua` is never
    /// native — the trait default (write + flush) is the emulation,
    /// sound exactly because `flush` is now real when negotiated.
    /// Unprobed, there is no device to describe: the default
    /// (write-through, emulated FUA) is reported.
    fn capabilities(&self) -> narf_block::BlockCaps {
        let flush_supported = probed_device()
            .map(|(_gate, dev)| dev.flush_supported())
            .unwrap_or(false);
        narf_block::BlockCaps {
            volatile_cache: flush_supported,
            fua: false,
        }
    }
}

/// The installed controller and the gate serialising access to it.
///
/// Leaked at install so the address is stable BY CONSTRUCTION rather than
/// by invariant. The earlier version stored the device inline in the
/// `Option` and handed out `&'static` references derived from a raw
/// pointer, resting on "installed once, never moved, never dropped" —
/// true today, but a later hot-unplug or re-probe change would turn it
/// into a use-after-free reachable only under load, and a test pinning
/// the invariant only catches that if someone runs it. Leaking removes
/// the question: the allocation outlives every reference unconditionally.
///
/// The `UnsafeCell` is what keeps the one `&mut` path sound. `req_gate`
/// admits a single holder at a time, so at most one `&mut VirtioBlkPci`
/// can exist, and no shared reference can overlap it.
struct InstalledDevice {
    /// Serialises device round-trips and every reference into `dev`.
    /// Spun on with interrupts ENABLED — see [`ReqGate`].
    req_gate: core::sync::atomic::AtomicBool,
    dev: core::cell::UnsafeCell<VirtioBlkPci>,
}

// SAFETY: every reference into `dev` is constructed while holding
// `req_gate`, which admits one holder at a time, so accesses are
// exclusive; `VirtioBlkPci` is `Send` (asserted below), so handing that
// exclusive access to whichever CPU wins the gate is fine.
unsafe impl Sync for InstalledDevice {}

const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<VirtioBlkPci>()
};

static CONTROLLER: IrqSafeSpinLock<Option<&'static InstalledDevice>> = IrqSafeSpinLock::new(None);

/// RAII holder for a device's request gate.
///
/// The synchronous block paths hold this instead of `CONTROLLER`.
/// `CONTROLLER` is an `IrqSafeSpinLock`, so holding it across a device
/// round-trip masks interrupts on the waiting CPU for the whole transfer
/// and forces every other CPU to spin with interrupts masked too. With a
/// filesystem workload — a desktop session loading thousands of small
/// files — that starves timers and RCU and livelocks the machine: the
/// stall watchdog caught three CPUs `SPIN-NOT-POLLING` on this exact lock
/// with work queued on every ready queue. Adding vCPUs made it worse,
/// because it is a thundering herd rather than a race.
///
/// The device's own `queue` lock still provides virtqueue mutual
/// exclusion, and `read_sectors` already releases it between completion
/// polls, so this gate only has to cover the shared scratch pool.
struct ReqGate<'a>(&'a core::sync::atomic::AtomicBool);

impl<'a> ReqGate<'a> {
    /// Acquire the gate. Interrupts keep their caller-supplied state so timer
    /// ticks, RCU quiescent states and the sleep pumps continue to run while we
    /// wait.
    ///
    /// On contention we do NOT pure-`spin_loop`: the gate holder may be a
    /// stackful task that was preempted mid-round-trip and is homed on THIS
    /// CPU, so spinning would monopolize the very CPU it needs to run on and
    /// livelock (the `no_park_backstop` thundering-herd convoy — the stall
    /// watchdog catches N CPUs `SPIN-NOT-POLLING` here with the gate held but no
    /// CPU in the critical section). After a short spin burst (cheap when the
    /// gate is held only briefly by a holder running on another CPU) we
    /// COOPERATIVELY YIELD so the executor can run the homed holder; it then
    /// completes and releases the gate, and we retry on re-poll. Yielding uses
    /// the well-tested own-stack yield path, not `no_preempt`.
    fn acquire(flag: &'a core::sync::atomic::AtomicBool) -> ReqGate<'a> {
        loop {
            // Fast path: brief spin for a gate held only momentarily by a
            // holder running on another CPU.
            for _ in 0..128 {
                if flag
                    .compare_exchange_weak(
                        false,
                        true,
                        core::sync::atomic::Ordering::Acquire,
                        core::sync::atomic::Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    return ReqGate(flag);
                }
                core::hint::spin_loop();
            }
            // Still contended: the holder may be descheduled and homed on THIS
            // CPU. Yield to the executor so it can run it. Falls back to a spin
            // when there is no stackful task to yield (e.g. early boot, or a
            // non-x86_64 build without the own-stack model).
            if !narf_scheduler::cooperative_yield() {
                // Can't yield: drain pending TLB shootdowns while spinning
                // (see `narf_lib::sync::service_masked_spin`).
                narf_lib::sync::service_masked_spin();
                core::hint::spin_loop();
            }
        }
    }
}

impl Drop for ReqGate<'_> {
    fn drop(&mut self) {
        self.0.store(false, core::sync::atomic::Ordering::Release);
    }
}

/// The installed slot, WITHOUT holding `CONTROLLER` for the caller's use
/// of it.
///
/// `CONTROLLER` is taken only long enough to copy the slot reference out,
/// then released, so a transfer runs with interrupts enabled. The slot is
/// leaked at install, so this reference is valid for the rest of the boot
/// with no invariant to defend — see [`InstalledDevice`].
fn probed_slot() -> Option<&'static InstalledDevice> {
    *CONTROLLER.lock()
}

/// The installed controller for a read-only use, serialised by its gate.
///
/// Returns the gate guard alongside the reference so the caller cannot
/// accidentally drop the guard while still holding the device.
fn probed_device() -> Option<(ReqGate<'static>, &'static VirtioBlkPci)> {
    let slot = probed_slot()?;
    let gate = ReqGate::acquire(&slot.req_gate);
    // SAFETY: `gate` is held for as long as the returned reference, and
    // the gate admits one holder at a time, so no other reference into
    // the cell — shared or exclusive — can overlap this one.
    Some((gate, unsafe { &*slot.dev.get() }))
}

/// The installed controller for the data path, without the gate. Sound
/// because the only `&mut` into the cell (`with_controller_mut`,
/// `enable_msix_for_probed`) exists under the gate and is used only before
/// the controller serves I/O (MSI-X enable at probe / in a smoke before its
/// transfers); the data path reads `mq` (an `Arc`) and the negotiated
/// flags, which those paths never change.
fn probed_device_ref() -> Option<&'static VirtioBlkPci> {
    let slot = probed_slot()?;
    // SAFETY: see above.
    Some(unsafe { &*slot.dev.get() })
}

/// The installed controller's address, or `None` before probe. Test hook
/// for the install-once invariant `with_device_unlocked` relies on.
#[doc(hidden)]
pub fn dbg_device_addr() -> Option<usize> {
    probed_slot().map(|s| s.dev.get() as usize)
}

/// Probe entry — installed via `bus::register_pci_driver`.
/// Idempotent: returns `Ok(())` when the controller is already
/// brought up.
pub fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    if CONTROLLER.lock().is_some() {
        return Ok(());
    }
    // Enable MEM_SPACE + BUS_MASTER on the device. Without BME the
    // virtio-pci controller can't DMA the descriptor / used rings.
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| narf_bus::ProbeError::BadDevice)?;

    // SAFETY: caller-authority, exclusive ownership of the device's
    // cfg + BAR windows for the duration of bring_up.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    let mut dev = match unsafe { VirtioBlkPci::bring_up(&device, &cap) } {
        Ok(d) => d,
        Err(_) => return Err(narf_bus::ProbeError::BadDevice),
    };
    // What `bring_up` wrote to the driver-feature registers.
    let mut negotiated = 1u64 << VIRTIO_F_VERSION_1;
    if dev.flush_supported() {
        negotiated |= 1u64 << VIRTIO_BLK_F_FLUSH;
    }
    if dev.discard_limits().max_discard_sectors > 0 {
        negotiated |= 1u64 << VIRTIO_BLK_F_DISCARD;
    }
    if dev.discard_limits().max_write_zeroes_sectors > 0 {
        negotiated |= 1u64 << VIRTIO_BLK_F_WRITE_ZEROES;
    }
    STATUS_REG.store(dev.common.addr(CC_DEVICE_STATUS), Ordering::Release);
    // MSI-X-driven completions (Linux `virtblk_probe` → `init_vq` with
    // per-queue vectors); the polled path remains the fallback.
    // SAFETY: caller-authority over the device, exclusive before install.
    let _ = unsafe { dev.enable_msix(&cap, &device) };
    // Leak the slot: an in-flight transfer may hold a reference into it,
    // and freeing that under a live guard would be a use-after-free
    // reachable only under load. `probe` early-returns when a controller
    // exists, so this happens once per boot.
    let slot: &'static InstalledDevice =
        alloc::boxed::Box::leak(alloc::boxed::Box::new(InstalledDevice {
            req_gate: core::sync::atomic::AtomicBool::new(false),
            dev: core::cell::UnsafeCell::new(dev),
        }));
    *CONTROLLER.lock() = Some(slot);
    let sleep = Calls {
        freeze: || probed_device_ref().map_or(Ok(()), VirtioBlkPci::freeze),
        restore: || probed_device_ref().map_or(Ok(()), VirtioBlkPci::restore),
    };
    crate::sleep::register("vblk0", cap, device, sleep);
    // The disk's sysfs parent, `<pci>/virtio<N>` (Linux
    // `register_virtio_device`), named before the disk registers.
    if let narf_bus::BusAddr::Pcie(pci) = device.addr {
        use narf_filesystem::sysfs::block_host::{self, DiskHost, VirtioDevice};
        let did = u32::from(device.id.device);
        block_host::set_disk_host(
            "vblk0",
            DiskHost::Virtio(VirtioDevice {
                pci,
                index: block_host::alloc_virtio_index(),
                // `virtio_pci_modern_probe`: a modern function's id is
                // offset from 0x1040, a transitional one's is its
                // subsystem id; the vendor is the subsystem vendor.
                device: did
                    .checked_sub(0x1040)
                    .unwrap_or(u32::from(device.id.subsystem_id)),
                vendor: u32::from(device.id.subsystem_vendor),
                driver: "virtio_blk",
                features: [negotiated, 0],
                status: sysfs_status,
            }),
        );
    }
    // Register against the unified block-device registry.
    let parent = alloc::sync::Arc::new(VirtioBlkBlockSync)
        as alloc::sync::Arc<dyn narf_block::BlockDeviceSync>;
    narf_block::register_block_device("vblk0", parent.clone());
    // Make GPT/MBR child devices visible to the root-mount walk. Without
    // this, a partitioned virtio disk only exposes its whole-disk parent, so
    // filesystem detection never reaches an ext4 root stored in a partition.
    // A scan failure is non-fatal: unpartitioned virtio disks remain usable
    // through the parent device just as before.
    let _ = narf_block::partition::scan_and_register_partitions(parent, "vblk0");
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from("vblk0"),
        kind: narf_drivers::BoundKind::Block,
        pci_vid: Some(VIRTIO_BLK_PCI_VENDOR),
        pci_did: Some(VIRTIO_BLK_PCI_DEVICE),
        domain: narf_drivers::BoundKind::Block.default_domain(),
    });
    Ok(())
}

/// Kernel VA of the installed device's `device_status` register (0 before
/// probe), for sysfs `virtio<N>/status`.
static STATUS_REG: AtomicU64 = AtomicU64::new(0);

/// Live `device_status` of the installed device (Linux `vp_get_status`).
fn sysfs_status() -> u8 {
    match STATUS_REG.load(Ordering::Acquire) {
        0 => 0,
        // SAFETY: the address of the common-config status byte of the
        // device mapped at probe; the mapping and slot are never freed.
        va => unsafe { narf_arch::mmio::read8(va) },
    }
}

/// Register the driver with the bus-level match table.
pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-blk-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_BLK_PCI_VENDOR,
            device: VIRTIO_BLK_PCI_DEVICE,
        },
        probe,
    });
}

/// Test-side accessor: run `f` against the probed controller.
pub fn with_controller<R>(f: impl FnOnce(&VirtioBlkPci) -> R) -> Option<R> {
    let (_gate, dev) = probed_device()?;
    Some(f(dev))
}

/// `true` once `probe` has installed a controller.
pub fn is_probed() -> bool {
    CONTROLLER.lock().is_some()
}

/// Enable MSI-X-driven completion on the probed controller. The
/// caller supplies the `Cap<BusDeviceCap, Write>` they got from
/// `claim_device_cap` (the same one the bus's match-table dispatch
/// hands the probe). Returns the IDT vector wired into the device.
pub fn enable_msix_for_probed(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<u8, VirtioPciError> {
    // The only `&mut` access to the installed controller. The gate admits
    // one holder at a time, so this cannot alias a shared reference handed
    // to a live transfer.
    let slot = probed_slot().ok_or(VirtioPciError::NoQueues)?;
    let _gate = ReqGate::acquire(&slot.req_gate);
    // SAFETY: `_gate` is held for the whole borrow and admits a single
    // holder, so this `&mut` is exclusive.
    let dev = unsafe { &mut *slot.dev.get() };
    if let Some(v) = dev.irq_vector {
        return Ok(v);
    }
    // SAFETY: caller-authority over the device.
    unsafe { dev.enable_msix(cap, device) }
}

/// Mutable accessor for the probed controller — used by tests that
/// want to switch on MSI-X mid-suite. Wave-3a pragmatic surface;
/// proper Wave-3b API has the registry hand back a typed handle.
pub fn with_controller_mut<R>(f: impl FnOnce(&mut VirtioBlkPci) -> R) -> Option<R> {
    let slot = probed_slot()?;
    let _gate = ReqGate::acquire(&slot.req_gate);
    // SAFETY: `_gate` is held for the whole borrow and admits a single
    // holder, so this `&mut` cannot alias any other reference into the cell.
    Some(f(unsafe { &mut *slot.dev.get() }))
}
