// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// MSI-X vector placement follows Linux drivers/virtio/virtio_pci_common.c
// (vp_find_vqs_msix, vp_request_msix_vectors, vp_set_vq_affinity), at
// ~/git/linux ecd997b0189a.

//! virtio-PCI modern transport (VirtIO 1.2 §4.1).
//!   <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>
//!
//! The modern transport places its register surface in BAR-mapped
//! MMIO instead of the cfg-space-resident layout the legacy
//! transport used. Five vendor-specific capabilities (cap ID 0x09)
//! discriminated by their `cfg_type` byte point at the BAR + offset
//! of each register region:
//!
//!   1 = Common configuration (the one drivers use for status,
//!       feature negotiation, queue setup).
//!   2 = Notify (BAR + offset where the driver writes
//!       `queue_notify_off * notify_off_multiplier`).
//!   3 = ISR status.
//!   4 = Device-specific configuration (e.g. block-device capacity).
//!   5 = PCI configuration access (alternate path; not used here).
//!
//! Register layout for `Common Cfg` (VirtIO 1.2 §4.1.4.3):
//!
//! | offset | name                     | width |
//! |--------|--------------------------|-------|
//! | 0x00   | device_feature_select    | u32   |
//! | 0x04   | device_feature           | u32   |
//! | 0x08   | driver_feature_select    | u32   |
//! | 0x0C   | driver_feature           | u32   |
//! | 0x10   | msix_config              | u16   |
//! | 0x12   | num_queues               | u16   |
//! | 0x14   | device_status            | u8    |
//! | 0x15   | config_generation        | u8    |
//! | 0x16   | queue_select             | u16   |
//! | 0x18   | queue_size               | u16   |
//! | 0x1A   | queue_msix_vector        | u16   |
//! | 0x1C   | queue_enable             | u16   |
//! | 0x1E   | queue_notify_off         | u16   |
//! | 0x20   | queue_desc               | u64   |
//! | 0x28   | queue_driver             | u64   |
//! | 0x30   | queue_device             | u64   |
//!
//! The driver maps control BARs with Device attributes (via `bus::map_bar_control`)
//! and reads/writes through the resulting `MmioRegion`s.

use narf_bus::{map_bar_control, BusDevice, MmioRegion};
use narf_interrupts::affinity::IrqAffinityDesc;
use narf_interrupts::group_cpus::{
    irq_calc_affinity_vectors, irq_create_affinity_masks, IrqAffinity,
};
use narf_memory::PhysAddr;

/// Vendor-specific cap id (PCIe spec § 7.7.4) that virtio uses for
/// its capability headers; shared with `virtio_blk.ko`.
pub use narf_drivers_virtio_blk::defs::VIRTIO_PCI_CAP_VENDOR;

/// `cfg_type` discriminator values (VirtIO 1.2 §4.1.4).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CfgType {
    Common = 1,
    Notify = 2,
    Isr = 3,
    Device = 4,
    PciCfg = 5,
    /// Shared memory region (VirtIO 1.2 §4.1.4.7) — a `virtio_pci_cap64` with
    /// a `shmid`. virtio-gpu uses shmid 0 as the host-visible blob window.
    SharedMemory = 8,
}

// `virtio_blk.ko` matches capabilities by the same values.
const _: () = {
    use narf_drivers_virtio_blk::defs as blk;
    assert!(CfgType::Common as u8 == blk::VIRTIO_PCI_CAP_COMMON_CFG);
    assert!(CfgType::Notify as u8 == blk::VIRTIO_PCI_CAP_NOTIFY_CFG);
    assert!(CfgType::Isr as u8 == blk::VIRTIO_PCI_CAP_ISR_CFG);
    assert!(CfgType::Device as u8 == blk::VIRTIO_PCI_CAP_DEVICE_CFG);
    assert!(CfgType::PciCfg as u8 == blk::VIRTIO_PCI_CAP_PCI_CFG);
};

impl CfgType {
    pub fn from_raw(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Common,
            2 => Self::Notify,
            3 => Self::Isr,
            4 => Self::Device,
            5 => Self::PciCfg,
            8 => Self::SharedMemory,
            _ => return None,
        })
    }
}

/// A discovered virtio shared-memory region cap (`virtio_pci_cap64`).
#[derive(Copy, Clone, Debug)]
pub struct VirtioShmCap {
    pub bar: u8,
    /// `shmid` (byte +5 of the cap): virtio-gpu host-visible window is 0.
    pub id: u8,
    /// 64-bit offset within the BAR.
    pub offset: u64,
    /// 64-bit region length.
    pub length: u64,
}

/// One discovered virtio-PCI cap header.
#[derive(Copy, Clone, Debug)]
pub struct VirtioCap {
    pub cfg_type: CfgType,
    pub bar: u8,
    /// Offset in the BAR.
    pub offset: u32,
    /// Length of the region in the BAR.
    pub length: u32,
    /// Only valid for `CfgType::Notify`. The notify register address
    /// is `bar.start + offset + queue_notify_off * notify_off_multiplier`.
    pub notify_off_multiplier: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VirtioPciError {
    NotPcie,
    NoVendorCap,
    BarMapFailed,
    /// `Common Cfg` cap missing — this is required for any working
    /// modern transport.
    NoCommonCfg,
    NoNotifyCfg,
    DeviceRejectedFeatures,
    /// Reset never completed: `device_status` did not read back 0.
    ResetTimeout,
    /// A virtio-gpu control command completed but returned an unexpected
    /// protocol response type.  Keeping the raw code makes boot-time
    /// scanout failures actionable without a separate tracing service.
    UnexpectedResponse(u32),
    NoQueues,
    /// `queue_size` / `queue_num_max` returned 0.
    QueueTooSmall,
    /// `add_buffer` couldn't fit the descriptor chain.
    AddBufferFailed,
    /// Polled completion never observed (timeout).
    CompletionTimeout,
    /// A bounded controlQ request cannot hold the caller's command stream.
    /// Callers must split work at a protocol boundary instead of truncating.
    RequestTooLarge,
    /// A DMA buffer for the request could not be allocated.
    OutOfMemory,
    /// A caller-supplied value is outside the protocol range (e.g. a
    /// VLAN VID above the 12-bit maximum). The command was not sent.
    InvalidArgument,
}

/// Per-device DMA scoping for a virtio-PCI function (Linux
/// `dma_configure` at probe, `vp_modern_probe`): in per-domain IOMMU
/// mode this attaches the function to its default domain, so every
/// buffer the driver allocates carries an IOVA and an unattached
/// device stays blocked (#4015). Virtio descriptors carry 64-bit
/// addresses, so widen the PCI default 32-bit masks — exactly the
/// addresses the unscoped allocator could already return, so
/// identity-mode behaviour is unchanged. Call before touching the
/// device: a configure failure (non-PCI / segment != 0 in PerDomain)
/// must fail probe before any DMA address is handed out.
pub fn configure_dma(device: &BusDevice) -> Result<narf_io::DmaDevice, VirtioPciError> {
    let mut dma = narf_bus::dma::configure(device).map_err(|_| VirtioPciError::BarMapFailed)?;
    let _ = dma.dma_set_mask_and_coherent(u64::MAX);
    Ok(dma)
}

/// Walk the standard cap list looking for the four virtio caps and
/// return them as a tuple `(common, notify, isr, device)`. Notify
/// includes the `notify_off_multiplier` extracted from offset 16 of
/// the header. The function reads only — caller's BusDevice cap is
/// the implicit authority since cfg-space reads are non-mutating.
///
/// # Safety
/// `device` must be PCIe + live; caller ensures cfg-space exclusivity
/// for the duration of the walk.
pub unsafe fn discover(device: &BusDevice) -> Result<VirtioCaps, VirtioPciError> {
    use narf_bus::pci_cap;

    let cfg = match device.kind {
        narf_bus::BusKind::Pcie { cfg_phys, .. } => cfg_phys,
        _ => return Err(VirtioPciError::NotPcie),
    };
    let mut common = None;
    let mut notify = None;
    let mut isr = None;
    let mut dev_c = None;
    let mut shm_host_visible = None;
    let mut cfg_type_mask = 0u32;
    // SAFETY: bounded cap-list walk.
    for hdr in unsafe { pci_cap::iter(device) }.map_err(|_| VirtioPciError::NotPcie)? {
        if hdr.id != VIRTIO_PCI_CAP_VENDOR {
            continue;
        }
        // Vendor-specific cap layout (VirtIO 1.2 §4.1.4):
        //   +0  cap_vndr (u8) = 0x09
        //   +1  cap_next (u8)
        //   +2  cap_len  (u8) — typically 16 (or 20 for Notify)
        //   +3  cfg_type (u8)
        //   +4  bar      (u8)
        //   +5  id       (u8) reserved
        //   +6  pad[2]
        //   +8  offset   (u32)
        //   +12 length   (u32)
        //   +16 notify_off_multiplier (u32) — Notify cap only
        // SAFETY: `cfg` is the device's identity-mapped PCI config space and
        // `hdr.offset` is a capability pointer (< 0x100) walked from the
        // standard cap list, so reading the vendor-cap fields at +3/+4 stays
        // within the 256-byte config region.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let cfg_type = unsafe { cfg_read8(cfg, hdr.offset + 3) };
        // Diagnostic: record every vendor-cap cfg_type seen, before the
        // recognised-only `from_raw` filter, so a missing shared-memory cap
        // (type 8) can be distinguished from a parse gap.
        cfg_type_mask |= 1u32 << (cfg_type as u32 & 31);
        // SAFETY: same identity-mapped cfg space; +4 (bar) is within the cap.
        let bar = unsafe { cfg_read8(cfg, hdr.offset + 4) };
        // SAFETY: same cfg space; +8 (offset, u32) lies within the >=16-byte
        // vendor cap and below 0x100.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let offset = unsafe { cfg_read32(cfg, hdr.offset + 8) };
        // SAFETY: same cfg space; +12 (length, u32) lies within the cap.
        let length = unsafe { cfg_read32(cfg, hdr.offset + 12) };
        let multi = if cfg_type == CfgType::Notify as u8 {
            // SAFETY: a Notify cap is >= 20 bytes by VirtIO 1.2 §4.1.4.4, so
            // the notify_off_multiplier field at +16 is in-bounds.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            unsafe { cfg_read32(cfg, hdr.offset + 16) }
        } else {
            0
        };
        let Some(cfg_kind) = CfgType::from_raw(cfg_type) else {
            continue;
        };
        let cap = VirtioCap {
            cfg_type: cfg_kind,
            bar,
            offset,
            length,
            notify_off_multiplier: multi,
        };
        match cfg_kind {
            CfgType::Common => common = Some(cap),
            CfgType::Notify => notify = Some(cap),
            CfgType::Isr => isr = Some(cap),
            CfgType::Device => dev_c = Some(cap),
            CfgType::PciCfg => {}
            CfgType::SharedMemory => {
                // virtio_pci_cap64: shmid at +5, 64-bit offset/length whose
                // high halves are at +16 (offset_hi) and +20 (length_hi); the
                // low halves reuse `offset`/`length` read above. Only the
                // host-visible window (shmid 0) is needed for blob mapping.
                // SAFETY: same identity-mapped cfg space, fields within the
                // >=24-byte cap64 and below 0x100.
                let id = unsafe { cfg_read8(cfg, hdr.offset + 5) };
                // SAFETY: same cfg space; +16/+20 lie within a cap64.
                let offset_hi = unsafe { cfg_read32(cfg, hdr.offset + 16) };
                // SAFETY: same cfg space.
                let length_hi = unsafe { cfg_read32(cfg, hdr.offset + 20) };
                // virtio-gpu exposes exactly one shared-memory region — the
                // host-visible window (shmid 1, VIRTIO_GPU_SHM_ID_HOST_VISIBLE;
                // NOT 0, which is VIRTIO_GPU_SHM_ID_UNDEFINED). Capture the
                // first shm cap regardless of id so the shmid numbering stays a
                // device concern, not a transport one.
                if shm_host_visible.is_none() {
                    shm_host_visible = Some(VirtioShmCap {
                        bar,
                        id,
                        offset: (offset as u64) | ((offset_hi as u64) << 32),
                        length: (length as u64) | ((length_hi as u64) << 32),
                    });
                }
            }
        }
    }

    let common = common.ok_or(VirtioPciError::NoCommonCfg)?;
    let notify = notify.ok_or(VirtioPciError::NoNotifyCfg)?;
    Ok(VirtioCaps {
        common,
        notify,
        isr,
        device_cfg: dev_c,
        shm_host_visible,
        cfg_type_mask,
    })
}

/// Resolve the guest-physical base and byte length of a shared-memory window.
/// The BAR base is guest-physical (assigned by firmware/QEMU), so
/// `base + cap.offset` is the address userspace maps for a host-visible blob.
///
/// # Safety
/// `device` must be the live PCIe device that produced `cap`.
pub unsafe fn shm_window_phys(
    device: &BusDevice,
    cap: &VirtioShmCap,
) -> Result<(u64, u64), VirtioPciError> {
    // Read the BAR base registers DIRECTLY and non-destructively. We must NOT
    // use `read_bar` here: its size-detection cycle writes 0xFFFF_FFFF into the
    // BAR before restoring it, and on the *live* 256 MiB window that transient
    // write makes QEMU attempt to remap the region at a bogus address
    // (0xffffffff_........), which KVM rejects with -EINVAL. We only need the
    // firmware/kernel-assigned base; the length comes from the cap.
    let cfg = match device.kind {
        narf_bus::BusKind::Pcie { cfg_phys, .. } => cfg_phys,
        _ => return Err(VirtioPciError::NotPcie),
    };
    let off = 0x10u64 + (cap.bar as u64) * 4; // BAR0 config offset + bar index
                                              // SAFETY: identity-mapped cfg space; off < 0x28 < 0x100.
    let lo = unsafe { cfg_read32(cfg, off) };
    let base_lo = (lo & 0xFFFF_FFF0) as u64;
    // Memory BAR type bits [2:1]: 0b10 => 64-bit (high half in the next slot).
    let mem64 = (lo & 0x0000_0006) == 0x0000_0004;
    let base = if mem64 {
        // SAFETY: same cfg space; the high slot is within the 256-byte region.
        let hi = unsafe { cfg_read32(cfg, off + 4) } as u64;
        (hi << 32) | base_lo
    } else {
        base_lo
    };
    // Unprogrammed BAR, or an implausible base (all-ones high half from a stray
    // size-detect) — treat as "no window" rather than handing QEMU garbage.
    if base_lo == 0 || (base >> 32) == 0xFFFF_FFFF {
        return Err(VirtioPciError::BarMapFailed);
    }
    let base = base
        .checked_add(cap.offset)
        .ok_or(VirtioPciError::BarMapFailed)?;
    Ok((base, cap.length))
}

/// Snapshot of the four caps a modern virtio-PCI driver needs.
#[derive(Debug)]
pub struct VirtioCaps {
    pub common: VirtioCap,
    pub notify: VirtioCap,
    pub isr: Option<VirtioCap>,
    pub device_cfg: Option<VirtioCap>,
    /// The host-visible shared-memory window (virtio-gpu shmid 0), if the
    /// device exposes one. Backs host3d mappable blob resources.
    pub shm_host_visible: Option<VirtioShmCap>,
    /// Diagnostic bitmask: bit N set if a vendor cap with `cfg_type == N` was
    /// seen during the walk (bit 8 => a shared-memory cap is present).
    pub cfg_type_mask: u32,
}

/// Mapped region for a virtio-PCI cap. Wraps `MmioRegion` + the
/// in-BAR offset so reads / writes target the right window.
///
/// Carries a `virt` field — the kernel virtual address that
/// resolves to the BAR. On x86_64 BARs in low RAM this is just
/// the phys (identity-mapped); on aarch64 (and any BAR above the
/// boot identity map) it's an ioremap'd kernel VA. All reads /
/// writes use `virt`, so the same code path works on both arches.
#[derive(Debug)]
pub struct VirtioRegion {
    pub region: MmioRegion,
    /// Kernel virtual base of the mapped BAR.
    pub virt: u64,
    pub offset: u64,
    pub length: u64,
}

impl VirtioRegion {
    /// Address of register at `off` bytes into the region. Always
    /// goes through `self.virt` so cross-arch / above-identity-map
    /// BARs work uniformly.
    #[inline]
    pub(crate) fn addr(&self, off: u64) -> u64 {
        self.virt + self.offset + off
    }

    /// Read a 32-bit register at `off` bytes into the region.
    ///
    /// # Safety
    /// `off + 4 <= self.length`.
    #[inline]
    pub unsafe fn read32(&self, off: u64) -> u32 {
        // SAFETY: caller-bounded; addr() honours the kernel-VA mapping.
        unsafe { narf_arch::mmio::read32(self.addr(off)) }
    }

    /// Write a 32-bit register at `off` bytes into the region.
    ///
    /// # Safety
    /// Same as `read32`.
    #[inline]
    pub unsafe fn write32(&self, off: u64, v: u32) {
        // SAFETY: caller-bounded.
        unsafe {
            narf_arch::mmio::write32(self.addr(off), v);
        }
    }

    /// 64-bit register split into two 32-bit writes (LE).
    /// VirtIO mandates that 64-bit common-cfg fields are written
    /// low-half first, high-half second — but on QEMU x86_64 we have
    /// the freedom to use 64-bit MMIO. The split form is universally
    /// safe.
    ///
    /// # Safety
    /// `off + 8 <= self.length` and the region must be a live MMIO mapping.
    #[inline]
    pub unsafe fn write64_split(&self, off: u64, v: u64) {
        // SAFETY: caller-bounded.
        unsafe {
            self.write32(off, v as u32);
            self.write32(off + 4, (v >> 32) as u32);
        }
    }

    /// Read a 16-bit register at `off` bytes into the region.
    ///
    /// # Safety
    /// `off + 2 <= self.length` and the region must be a live MMIO mapping.
    #[inline]
    pub unsafe fn read16(&self, off: u64) -> u16 {
        // SAFETY: caller-bounded.
        unsafe { narf_arch::mmio::read16(self.addr(off)) }
    }

    /// Write a 16-bit register at `off` bytes into the region.
    ///
    /// # Safety
    /// `off + 2 <= self.length` and the region must be a live MMIO mapping.
    #[inline]
    pub unsafe fn write16(&self, off: u64, v: u16) {
        // SAFETY: caller-bounded.
        unsafe {
            narf_arch::mmio::write16(self.addr(off), v);
        }
    }

    /// Read an 8-bit register at `off` bytes into the region.
    ///
    /// # Safety
    /// `off < self.length` and the region must be a live MMIO mapping.
    #[inline]
    pub unsafe fn read8(&self, off: u64) -> u8 {
        // SAFETY: caller-bounded.
        unsafe { narf_arch::mmio::read8(self.addr(off)) }
    }

    /// Write an 8-bit register at `off` bytes into the region.
    ///
    /// # Safety
    /// `off < self.length` and the region must be a live MMIO mapping.
    #[inline]
    pub unsafe fn write8(&self, off: u64, v: u8) {
        // SAFETY: caller-bounded.
        unsafe {
            narf_arch::mmio::write8(self.addr(off), v);
        }
    }
}

/// Map a virtio-PCI cap's BAR + carve out the cap's window.
///
/// The control BAR is mapped once with Device attributes, even when its PCI
/// header declares it prefetchable. Repeated capabilities and MSI-X accesses
/// reuse that typed mapping. The returned VA already includes any sub-page
/// BAR offset; the capability's offset is added by `VirtioRegion::addr`.
///
/// # Safety
/// Forwarded to `bus::map_bar_control`. Caller owns
/// the device exclusively.
pub unsafe fn map_cap(device: &BusDevice, cap: &VirtioCap) -> Result<VirtioRegion, VirtioPciError> {
    // SAFETY: caller-asserted.
    let region =
        unsafe { map_bar_control(device, cap.bar) }.map_err(|_| VirtioPciError::BarMapFailed)?;
    Ok(VirtioRegion {
        region,
        virt: region.virt,
        offset: cap.offset as u64,
        length: cap.length as u64,
    })
}

// ── Common Cfg register offsets ─────────────────────────────────────

// Shared with `virtio_blk.ko` (`narf-drivers-virtio-blk`).
pub use narf_drivers_virtio_blk::defs::{
    CC_CONFIG_GENERATION, CC_DEVICE_FEATURE, CC_DEVICE_FEATURE_SELECT, CC_DEVICE_STATUS,
    CC_DRIVER_FEATURE, CC_DRIVER_FEATURE_SELECT, CC_MSIX_CONFIG, CC_NUM_QUEUES, CC_QUEUE_DESC,
    CC_QUEUE_DEVICE, CC_QUEUE_DRIVER, CC_QUEUE_ENABLE, CC_QUEUE_MSIX_VECTOR, CC_QUEUE_NOTIFY_OFF,
    CC_QUEUE_SELECT, CC_QUEUE_SIZE,
};

// ── Shared transport bring-up (VirtIO 1.2 §3.1.1) ──────────────────

/// `VIRTIO_RING_F_EVENT_IDX` (bit 29, transport): fine-grained
/// notification suppression; a queue whose device negotiated it must
/// be told via `Virtqueue::set_event_idx`.
pub const VIRTIO_RING_F_EVENT_IDX: u64 = 29;

/// The want-mask [`bring_up`] negotiates from: the class's own `want`
/// plus the transport features every class takes when offered —
/// VERSION_1 (mandatory), ACCESS_PLATFORM (descriptor addresses are
/// platform/bus addresses, so a device requiring it must be told), and
/// EVENT_IDX (notification suppression). Pure, for fixture tests.
pub fn bring_up_want(want: u64) -> u64 {
    want | (1u64 << crate::VIRTIO_F_VERSION_1)
        | (1u64 << crate::VIRTIO_F_ACCESS_PLATFORM)
        | (1u64 << VIRTIO_RING_F_EVENT_IDX)
}

/// Reset the device, acknowledge it, and negotiate features: the
/// §3.1.1 sequence every virtio-PCI class used to hand-roll (most
/// without the reset wait, ACCESS_PLATFORM, or FAILED on rejection).
/// Returns the negotiated feature bitmap; the caller sets up queues
/// ([`setup_queue`], `set_event_idx` when EVENT_IDX negotiated) and
/// finishes with [`driver_ok`]. On rejection the device is left with
/// FAILED set, as Linux `virtio_dev_probe` leaves it.
///
/// # Safety
/// Caller owns the device's common-cfg region exclusively.
pub unsafe fn bring_up(common: &VirtioRegion, want: u64) -> Result<u64, VirtioPciError> {
    // SAFETY: caller-owned common-cfg region.
    unsafe { bring_up_select(common, |_| want) }
}

/// `virtio_reset_device`: reset the device and wait until it is done. It has no
/// queue and answers no request after this.
///
/// # Safety
/// Caller owns the device's common-cfg region exclusively.
pub unsafe fn reset(common: &VirtioRegion) -> Result<(), VirtioPciError> {
    // SAFETY: caller-owned common-cfg region.
    unsafe {
        common.write8(CC_DEVICE_STATUS, 0);
    }
    // §3.1.1 step 1: wait for the reset to complete before touching
    // the device again.
    let reset_done = narf_scheduler::responsive_spin_until(
        // SAFETY: same region.
        || unsafe { common.read8(CC_DEVICE_STATUS) } == 0,
        narf_time::Deadline::after_ms(1_000),
    );
    if reset_done {
        Ok(())
    } else {
        Err(VirtioPciError::ResetTimeout)
    }
}

/// [`bring_up`] with the class want-mask chosen from the offered
/// bitmap, for classes whose optional features are only meaningful
/// in combination (virtio-gpu blob/context-init require VirGL).
///
/// # Safety
/// Caller owns the device's common-cfg region exclusively.
pub unsafe fn bring_up_select(
    common: &VirtioRegion,
    want: impl FnOnce(u64) -> u64,
) -> Result<u64, VirtioPciError> {
    // SAFETY: caller-owned common-cfg region.
    unsafe { reset(common) }?;
    // SAFETY: same region.
    let offered = unsafe {
        common.write8(CC_DEVICE_STATUS, crate::VIRTIO_STATUS_ACKNOWLEDGE as u8);
        common.write8(
            CC_DEVICE_STATUS,
            (crate::VIRTIO_STATUS_ACKNOWLEDGE | crate::VIRTIO_STATUS_DRIVER) as u8,
        );
        common.write32(CC_DEVICE_FEATURE_SELECT, 0);
        let lo = common.read32(CC_DEVICE_FEATURE) as u64;
        common.write32(CC_DEVICE_FEATURE_SELECT, 1);
        let hi = common.read32(CC_DEVICE_FEATURE) as u64;
        lo | (hi << 32)
    };
    let Some(negotiated) = crate::negotiate_features(offered, bring_up_want(want(offered))) else {
        // SAFETY: same region.
        unsafe { fail(common) };
        return Err(VirtioPciError::DeviceRejectedFeatures);
    };
    // SAFETY: same region.
    let post = unsafe {
        common.write32(CC_DRIVER_FEATURE_SELECT, 0);
        common.write32(CC_DRIVER_FEATURE, negotiated as u32);
        common.write32(CC_DRIVER_FEATURE_SELECT, 1);
        common.write32(CC_DRIVER_FEATURE, (negotiated >> 32) as u32);
        common.write8(
            CC_DEVICE_STATUS,
            (crate::VIRTIO_STATUS_ACKNOWLEDGE
                | crate::VIRTIO_STATUS_DRIVER
                | crate::VIRTIO_STATUS_FEATURES_OK) as u8,
        );
        common.read8(CC_DEVICE_STATUS)
    };
    if post & crate::VIRTIO_STATUS_FEATURES_OK as u8 == 0 {
        // SAFETY: same region.
        unsafe { fail(common) };
        return Err(VirtioPciError::DeviceRejectedFeatures);
    }
    Ok(negotiated)
}

/// Set FAILED on a device whose bring-up is being abandoned.
///
/// # Safety
/// Caller owns the device's common-cfg region exclusively.
pub unsafe fn fail(common: &VirtioRegion) {
    // SAFETY: caller-owned common-cfg region.
    unsafe {
        let status = common.read8(CC_DEVICE_STATUS);
        common.write8(CC_DEVICE_STATUS, status | crate::VIRTIO_STATUS_FAILED as u8);
    }
}

/// Finish bring-up: DRIVER_OK once queues are set up (§3.1.1 step 8).
///
/// # Safety
/// Caller owns the device's common-cfg region exclusively, and
/// [`bring_up`] succeeded on it.
pub unsafe fn driver_ok(common: &VirtioRegion) {
    // SAFETY: caller-owned common-cfg region.
    unsafe {
        common.write8(
            CC_DEVICE_STATUS,
            (crate::VIRTIO_STATUS_ACKNOWLEDGE
                | crate::VIRTIO_STATUS_DRIVER
                | crate::VIRTIO_STATUS_FEATURES_OK
                | crate::VIRTIO_STATUS_DRIVER_OK) as u8,
        );
    }
}

/// The device's maximum size for queue `q_idx` (`queue_size` after
/// `queue_select`), 0 when the queue does not exist.
///
/// # Safety
/// Caller owns the device's common-cfg region exclusively.
pub unsafe fn queue_max(common: &VirtioRegion, q_idx: u16) -> u16 {
    // SAFETY: caller-owned common-cfg region.
    unsafe {
        common.write16(CC_QUEUE_SELECT, q_idx);
        common.read16(CC_QUEUE_SIZE)
    }
}

/// Program queue `q_idx` from `layout` and enable it, binding
/// `msix_vector` (`0xFFFF` = VIRTIO_MSI_NO_VECTOR, polled/legacy
/// completion). Returns `queue_notify_off`. The layout capacity must
/// not exceed [`queue_max`].
///
/// # Safety
/// Caller owns the device's common-cfg region exclusively; the layout
/// addresses are device-visible DMA.
pub unsafe fn setup_queue(
    common: &VirtioRegion,
    q_idx: u16,
    layout: &crate::queue::VirtqueueLayout,
    msix_vector: u16,
) -> Result<u16, VirtioPciError> {
    // SAFETY: caller-owned common-cfg region.
    let qmax = unsafe { queue_max(common, q_idx) };
    if qmax == 0 || layout.capacity() > qmax {
        return Err(VirtioPciError::QueueTooSmall);
    }
    // SAFETY: same region; queue still selected from queue_max.
    let notify_off = unsafe {
        common.write16(CC_QUEUE_SIZE, layout.capacity());
        common.write64_split(CC_QUEUE_DESC, layout.desc_table().raw());
        common.write64_split(CC_QUEUE_DRIVER, layout.avail_ring().raw());
        common.write64_split(CC_QUEUE_DEVICE, layout.used_ring().raw());
        common.write16(CC_QUEUE_MSIX_VECTOR, msix_vector);
        let notify_off = common.read16(CC_QUEUE_NOTIFY_OFF);
        common.write16(CC_QUEUE_ENABLE, 1);
        notify_off
    };
    Ok(notify_off)
}

// ── MSI-X enablement (shared across virtio-PCI drivers) ────────────

/// The affinity Linux gives the per-queue MSI-X vectors of a virtio-PCI
/// device whose driver passes `desc` to `virtio_find_vqs`
/// (`vp_find_vqs_msix`, one vector per queue → `vp_request_msix_vectors`):
/// the config vector first, as one more pre-vector (`desc->pre_vectors++`),
/// then `nr_vq_vectors` queue vectors, allocated with
/// `pci_alloc_irq_vectors_affinity(nvectors, nvectors, PCI_IRQ_MSIX |
/// PCI_IRQ_AFFINITY, desc)`. Element `i` is the descriptor of the vector of
/// the `i`th queue that has a callback.
///
/// `None` — unmanaged, `irq_default_affinity` — when the driver passes no
/// `desc` (virtio-net, -console, -gpu, -input, -iommu, 9p, vsock), and
/// when `irq_calc_affinity_vectors` cannot give every queue a vector or
/// nothing is spread: Linux then falls back to
/// `VP_VQ_VECTOR_POLICY_SHARED`, which drops `desc`.
pub fn vp_vq_affinity(
    desc: Option<IrqAffinity>,
    nr_vq_vectors: u32,
) -> Option<alloc::vec::Vec<IrqAffinityDesc>> {
    let mut desc = desc?;
    // virtio config vector
    desc.pre_vectors += 1;
    let nvectors = 1 + nr_vq_vectors;
    if irq_calc_affinity_vectors(nvectors, nvectors, &desc) < nvectors {
        return None;
    }
    let masks = irq_create_affinity_masks(nvectors, &mut desc)?;
    Some(masks.into_iter().skip(1).collect())
}

/// Enable MSI-X on a virtio-PCI device and bind one queue to one
/// MSI-X vector. Factored out of virtio-blk-pci so every live
/// driver can share it. Returned `(irq_vector, MsixTable)` is
/// stashed by the driver so completion paths can wait on it via
/// `narf_interrupts::wait_for_irq(irq_vector)`.
///
/// The vector is unmanaged (`irq_default_affinity`; the interrupt core
/// picks the CPU), as for the Linux drivers that pass no `struct
/// irq_affinity` to `virtio_find_vqs`. A driver whose Linux counterpart
/// passes one uses [`enable_msix_queue_affinity`].
///
/// # Safety
/// Caller owns the device's BAR + cfg-space exclusively.
pub unsafe fn enable_msix_queue(
    common: &VirtioRegion,
    cap: &narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    device: &narf_bus::BusDevice,
    q_idx: u16,
) -> Result<(u8, narf_bus::MsixTable), VirtioPciError> {
    // SAFETY: forwarded.
    unsafe { enable_msix_queue_affinity(common, cap, device, q_idx, None) }
}

/// [`enable_msix_queue`] with the queue vector's affinity descriptor
/// (from [`vp_vq_affinity`]; `None` is unmanaged).
///
/// # Safety
/// Caller owns the device's BAR + cfg-space exclusively.
pub unsafe fn enable_msix_queue_affinity(
    common: &VirtioRegion,
    cap: &narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    device: &narf_bus::BusDevice,
    q_idx: u16,
    affinity: Option<&IrqAffinityDesc>,
) -> Result<(u8, narf_bus::MsixTable), VirtioPciError> {
    let mut table =
        narf_bus::msix::enable_msix(cap, device).map_err(|_| VirtioPciError::BarMapFailed)?;
    let v = narf_interrupts::vector::alloc().map_err(|_| VirtioPciError::BarMapFailed)?;
    let _ = table.alloc_vector().ok_or(VirtioPciError::BarMapFailed)?;
    // SAFETY: caller-asserted exclusive ownership.
    unsafe { table.activate_vector(0, v, affinity) }.map_err(|_| VirtioPciError::BarMapFailed)?;
    // SAFETY: same.
    unsafe { table.enable() }.map_err(|_| VirtioPciError::BarMapFailed)?;
    // SAFETY: identity-mapped MMIO common-cfg region.
    unsafe {
        common.write16(CC_QUEUE_SELECT, q_idx);
        common.write16(CC_QUEUE_MSIX_VECTOR, 0);
    }
    // SAFETY: same.
    let actual = unsafe { common.read16(CC_QUEUE_MSIX_VECTOR) };
    if actual != 0 {
        return Err(VirtioPciError::BarMapFailed);
    }
    Ok((v, table))
}

/// One bound virtio queue: the IDT vector its interrupts land on
/// plus the MSI-X table slot the device was told to signal.
/// `None` on either side means that queue has no interrupt path
/// (table full, IDT exhausted, or the device rejected the binding)
/// and its consumer falls back to polling. The slot is returned
/// alongside the vector so a caller can point a second queue at
/// the same slot (a TX queue sharing its pair's RX vector).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixQueueBinding {
    pub idt_vector: Option<u8>,
    pub slot: Option<u16>,
}

/// Enable MSI-X and bind *each* RX queue in `queues` to its own MSI-X
/// vector. Unlike [`enable_msix_queue`] (which hardcodes table slot 0 for
/// a single queue), this reserves one table slot + one IDT vector per
/// entry, so every queue can park on its own interrupt instead of
/// polling. `queues` holds the RX queue index per entry (queue `2*K` for
/// pair `K`). Each vector is unmanaged, as Linux virtio-net's
/// `virtio_find_vqs(.., NULL)`: the interrupt core places it
/// (`irq_default_affinity`) until the driver applies its own affinity
/// (`virtnet_set_affinity` → `irq_set_affinity_and_hint`).
///
/// Returns the shared [`MsixTable`] plus a per-entry `Vec<MsixQueueBinding>`
/// — `None` fields for any queue that couldn't get a slot/vector
/// (table full, IDT exhausted, or the device rejected the binding). A
/// `None` entry is not an error: the caller's forwarder falls back to its
/// polled cadence for that queue, so the device still works, just without
/// the IRQ fast-path on that queue.
///
/// # Safety
/// Caller owns the device's BAR + cfg-space exclusively (single-threaded
/// probe, before the controller is shared).
pub unsafe fn enable_msix_rx_queues(
    common: &VirtioRegion,
    cap: &narf_capabilities::Cap<narf_bus::BusDeviceCap, narf_capabilities::Write>,
    device: &narf_bus::BusDevice,
    queues: &[u16],
) -> Result<(narf_bus::MsixTable, alloc::vec::Vec<MsixQueueBinding>), VirtioPciError> {
    let mut table =
        narf_bus::msix::enable_msix(cap, device).map_err(|_| VirtioPciError::BarMapFailed)?;
    let mut bindings: alloc::vec::Vec<MsixQueueBinding> =
        alloc::vec::Vec::with_capacity(queues.len());
    // Program each entry while MSI-X delivery is still gated off (PCIe
    // §6.1.4 recommended order): reserve a slot, activate it, then bind
    // the virtio queue to that slot. Enable once at the end.
    for &q_idx in queues {
        let slot = match table.alloc_vector() {
            Some(mv) => mv.vector,
            None => {
                bindings.push(MsixQueueBinding {
                    idt_vector: None,
                    slot: None,
                });
                continue;
            }
        };
        let v = match narf_interrupts::vector::alloc() {
            Ok(v) => v,
            Err(_) => {
                bindings.push(MsixQueueBinding {
                    idt_vector: None,
                    slot: None,
                });
                continue;
            }
        };
        // SAFETY: caller owns the device's BAR exclusively.
        if unsafe { table.activate_vector(slot, v, None) }.is_err() {
            bindings.push(MsixQueueBinding {
                idt_vector: None,
                slot: None,
            });
            continue;
        }
        // Bind virtio queue `q_idx` to MSI-X table slot `slot`; the
        // readback inside confirms the device accepted the binding.
        // SAFETY: caller owns the device's common-cfg region.
        let ok = unsafe { bind_queue_msix_vector(common, q_idx, slot) };
        bindings.push(MsixQueueBinding {
            idt_vector: if ok { Some(v) } else { None },
            slot: if ok { Some(slot) } else { None },
        });
    }
    // SAFETY: caller owns the device; flip the global MSI-X enable gate.
    unsafe { table.enable() }.map_err(|_| VirtioPciError::BarMapFailed)?;
    Ok((table, bindings))
}

/// Bind one virtio queue to an already-programmed MSI-X table slot:
/// write `queue_select` + `queue_msix_vector` in the common cfg and
/// read back. Returns `true` iff the device accepted the binding.
/// Shared by [`enable_msix_rx_queues`] and by callers that point a
/// second queue at an existing slot (a TX queue sharing its pair's
/// RX vector).
///
/// # Safety
/// Caller owns the device's common-cfg region exclusively.
pub unsafe fn bind_queue_msix_vector(common: &VirtioRegion, q_idx: u16, slot: u16) -> bool {
    // SAFETY: identity-mapped MMIO common-cfg region.
    unsafe {
        common.write16(CC_QUEUE_SELECT, q_idx);
        common.write16(CC_QUEUE_MSIX_VECTOR, slot);
    }
    // SAFETY: same. Readback confirms the device accepted the binding.
    let actual = unsafe { common.read16(CC_QUEUE_MSIX_VECTOR) };
    actual == slot
}

/// Bind the device-config-change vector: write `msix_config` in the
/// common cfg and read back. Returns `true` iff the device accepted
/// it. The table slot itself must already be allocated + programmed
/// (see [`alloc_msix_config_vector`]).
///
/// # Safety
/// Caller owns the device's common-cfg region exclusively.
pub unsafe fn bind_config_msix_vector(common: &VirtioRegion, slot: u16) -> bool {
    // SAFETY: identity-mapped MMIO common-cfg region.
    unsafe {
        common.write16(CC_MSIX_CONFIG, slot);
    }
    // SAFETY: same. Readback confirms the device accepted the binding.
    let actual = unsafe { common.read16(CC_MSIX_CONFIG) };
    actual == slot
}

/// Reserve one MSI-X table slot for device configuration changes and
/// activate it at a fresh IDT vector, unmanaged (Linux
/// `vp_request_msix_vectors` requests the config vector with a plain
/// `request_irq`; with a driver `desc` it is a pre-vector, unmanaged
/// too). Returns `(idt_vector, slot)`; the caller binds the slot into
/// the common cfg with [`bind_config_msix_vector`]. Takes the table
/// `&mut` — never re-discovers it — so a driver that already bound
/// queue vectors on the same table cannot clobber them by
/// re-acquiring (a fresh `enable_msix` resets the slot allocator
/// to 0, so a second acquisition would reprogram slot 0 underneath
/// the live queue bindings).
///
/// # Safety
/// Caller owns the device's BAR + cfg-space exclusively.
pub unsafe fn alloc_msix_config_vector(
    table: &mut narf_bus::MsixTable,
) -> Result<(u8, u16), VirtioPciError> {
    let slot = table
        .alloc_vector()
        .ok_or(VirtioPciError::BarMapFailed)?
        .vector;
    let v = narf_interrupts::vector::alloc().map_err(|_| VirtioPciError::BarMapFailed)?;
    // SAFETY: caller owns the device's BAR exclusively.
    unsafe { table.activate_vector(slot, v, None) }.map_err(|_| VirtioPciError::BarMapFailed)?;
    Ok((v, slot))
}

// ── helpers ─────────────────────────────────────────────────────────

#[inline]
unsafe fn cfg_read8(cfg: PhysAddr, off: u64) -> u8 {
    // SAFETY: caller asserts the slot is readable; reached through
    // the segment's ECAM window, not a raw physical address.
    unsafe {
        match narf_bus::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u8),
            None => u8::MAX,
        }
    }
}

#[inline]
unsafe fn cfg_read32(cfg: PhysAddr, off: u64) -> u32 {
    // SAFETY: caller asserts the slot is readable + 4-byte aligned;
    // reached through the segment's ECAM window.
    unsafe {
        match narf_bus::ecam::ptr_for(cfg, off) {
            Some(p) => core::ptr::read_volatile(p as *const u32),
            None => u32::MAX,
        }
    }
}

/// How a virtio PCI device id binds (VirtIO 1.2 \u{00a7}4.1.2):
/// legacy-only ids `0x1000..=0x103f` speak only the legacy
/// transport, transitional ids in that range with the modern
/// caps present may use either, and `0x1040..` are modern-only
/// (`0x1040 + virtio device type`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VirtioPciIdClass {
    /// Not a virtio device id.
    NotVirtio,
    /// `0x1000..=0x103f`: legacy or transitional.
    LegacyOrTransitional,
    /// `0x1040..=0x107f`: modern only.
    Modern,
}

/// Classify a PCI device id for transport binding. The caller
/// still checks for the modern vendor caps before treating a
/// legacy-range device as transitional; without them it is
/// legacy-only and the modern bring-up must refuse it.
pub fn virtio_pci_id_class(device_id: u16) -> VirtioPciIdClass {
    match device_id {
        0x1000..=0x103f => VirtioPciIdClass::LegacyOrTransitional,
        0x1040..=0x107f => VirtioPciIdClass::Modern,
        _ => VirtioPciIdClass::NotVirtio,
    }
}

/// Virtio device type of a modern id (`0x1040 + type`); `None`
/// outside the modern range, where the type lives in the
/// subsystem id instead.
pub fn virtio_modern_device_type(device_id: u16) -> Option<u16> {
    match virtio_pci_id_class(device_id) {
        VirtioPciIdClass::Modern => Some(device_id - 0x1040),
        _ => None,
    }
}

#[cfg(test)]
mod lanef_virtio_transitional_tests {
    use super::*;

    #[test]
    fn pci_id_classes() {
        assert_eq!(
            virtio_pci_id_class(0x1000),
            VirtioPciIdClass::LegacyOrTransitional
        );
        assert_eq!(
            virtio_pci_id_class(0x103f),
            VirtioPciIdClass::LegacyOrTransitional
        );
        assert_eq!(virtio_pci_id_class(0x1041), VirtioPciIdClass::Modern);
        assert_eq!(virtio_pci_id_class(0x0fff), VirtioPciIdClass::NotVirtio);
        assert_eq!(virtio_modern_device_type(0x1042), Some(2));
        assert_eq!(virtio_modern_device_type(0x1001), None);
    }
}

/// Legacy (transitional) virtio-pci queue addressing
/// decision (#4104), pure for the legacy transport slice:
/// the legacy `QUEUE_PFN` register holds the queue ring
/// physical address shifted right by the page shift the
/// device reports in `QUEUE_ALIGN`; a ring that is not
/// aligned to that boundary, or whose PFN overflows the
/// 32-bit register, cannot be programmed and must refuse
/// rather than truncate — a truncated PFN points the device
/// at unrelated memory. Modern-only policy is unchanged:
/// this only decides what a legacy bind may program.
pub fn legacy_queue_pfn(ring_phys: u64, queue_align: u32) -> Option<u32> {
    if queue_align == 0 || !queue_align.is_power_of_two() {
        return None;
    }
    let align = u64::from(queue_align);
    if ring_phys % align != 0 {
        return None;
    }
    let shift = align.trailing_zeros();
    let pfn = ring_phys >> shift;
    u32::try_from(pfn).ok()
}

#[cfg(test)]
mod w2l5_legacy_pfn_tests {
    use super::legacy_queue_pfn;

    #[test]
    fn legacy_pfn_alignment_and_overflow() {
        assert_eq!(legacy_queue_pfn(0x10_0000, 4096), Some(0x100));
        assert_eq!(legacy_queue_pfn(0x10_0800, 4096), None);
        assert_eq!(legacy_queue_pfn(0x10_0000, 0), None);
        assert_eq!(legacy_queue_pfn(0x10_0000, 3000), None);
        assert_eq!(legacy_queue_pfn(1u64 << 44, 4096), None);
        assert_eq!(legacy_queue_pfn(0, 4096), Some(0));
    }
}
