// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio-mmio legacy (version 1) transport layout (#4104).
//!
//! The mmio probe rejects version 1 and only blk binds over
//! virtio-mmio, so aarch64 QEMU virtio-mmio net/console/rng stay
//! unbound. The legacy-PFN slice landed for PCI; this is the mmio
//! half: the version-1 register map (virtio spec §4.2.2 legacy
//! interface), guest-page-size/PFN queue addressing, and the
//! split-ring memory layout a legacy queue requires. Binding the
//! classes over it and the legacy-vs-modern policy call remain
//! the #4104 remainder.

/// `MagicValue` register offset (reads `0x74726976`, "virt").
pub const REG_MAGIC: u32 = 0x000;
/// `Version` register offset (1 = legacy, 2 = modern).
pub const REG_VERSION: u32 = 0x004;
/// `DeviceID` register offset.
pub const REG_DEVICE_ID: u32 = 0x008;
/// `VendorID` register offset.
pub const REG_VENDOR_ID: u32 = 0x00c;
/// `HostFeatures` register offset (legacy: one 32-bit word).
pub const REG_HOST_FEATURES: u32 = 0x010;
/// `HostFeaturesSel` register offset.
pub const REG_HOST_FEATURES_SEL: u32 = 0x014;
/// `GuestFeatures` register offset.
pub const REG_GUEST_FEATURES: u32 = 0x020;
/// `GuestFeaturesSel` register offset.
pub const REG_GUEST_FEATURES_SEL: u32 = 0x024;
/// `GuestPageSize` register offset (legacy only).
pub const REG_GUEST_PAGE_SIZE: u32 = 0x028;
/// `QueueSel` register offset.
pub const REG_QUEUE_SEL: u32 = 0x030;
/// `QueueNumMax` register offset.
pub const REG_QUEUE_NUM_MAX: u32 = 0x034;
/// `QueueNum` register offset.
pub const REG_QUEUE_NUM: u32 = 0x038;
/// `QueueAlign` register offset (legacy only).
pub const REG_QUEUE_ALIGN: u32 = 0x03c;
/// `QueuePFN` register offset (legacy only).
pub const REG_QUEUE_PFN: u32 = 0x040;
/// `QueueNotify` register offset.
pub const REG_QUEUE_NOTIFY: u32 = 0x050;
/// `InterruptStatus` register offset.
pub const REG_INTERRUPT_STATUS: u32 = 0x060;
/// `InterruptACK` register offset.
pub const REG_INTERRUPT_ACK: u32 = 0x064;
/// `Status` register offset.
pub const REG_STATUS: u32 = 0x070;
/// `Config` space base offset.
pub const REG_CONFIG: u32 = 0x100;

/// The magic value every virtio-mmio device reports.
pub const MAGIC: u32 = 0x7472_6976;

/// Which mmio interface a device speaks, from `Version`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmioVersion {
    /// Version 1: PFN queue addressing, 32-bit feature words.
    Legacy,
    /// Version 2: descriptor/driver/device address registers.
    Modern,
}

/// Classify a `Version` register read. Anything else is not a
/// virtio-mmio device this driver can bind.
pub fn classify_version(version: u32) -> Option<MmioVersion> {
    match version {
        1 => Some(MmioVersion::Legacy),
        2 => Some(MmioVersion::Modern),
        _ => None,
    }
}

/// Legacy queue addressing: the device takes a page frame number
/// at the negotiated guest page size. The queue memory must be
/// aligned to `QueueAlign` and the PFN is `addr >> page_shift`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyQueueAddr {
    /// Value to write to `QueuePFN`.
    pub pfn: u32,
    /// Guest page size negotiated via `GuestPageSize`.
    pub page_size: u32,
}

/// Compute the PFN for queue memory at `addr`. Refuses a
/// non-power-of-two page size, an address not aligned to
/// `queue_align`, and PFNs that do not fit the 32-bit register.
pub fn queue_pfn(addr: u64, page_size: u32, queue_align: u32) -> Option<LegacyQueueAddr> {
    if !page_size.is_power_of_two() || page_size < 4096 {
        return None;
    }
    if queue_align == 0 || !queue_align.is_power_of_two() {
        return None;
    }
    if addr % u64::from(queue_align) != 0 || addr % u64::from(page_size) != 0 {
        return None;
    }
    let pfn = addr / u64::from(page_size);
    Some(LegacyQueueAddr {
        pfn: u32::try_from(pfn).ok()?,
        page_size,
    })
}

/// Byte layout of a legacy split ring with `num` entries: the
/// descriptor table, then the available ring, then the used ring
/// aligned up to `queue_align` (virtio spec §2.6 legacy layout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingLayout {
    /// Offset of the descriptor table (always 0).
    pub desc_offset: usize,
    /// Offset of the available ring.
    pub avail_offset: usize,
    /// Offset of the used ring.
    pub used_offset: usize,
    /// Total bytes the queue allocation must cover.
    pub total_bytes: usize,
}

/// Compute the legacy ring layout. `num` must be a power of two.
pub fn ring_layout(num: u32, queue_align: u32) -> Option<RingLayout> {
    if num == 0 || !num.is_power_of_two() || !queue_align.is_power_of_two() {
        return None;
    }
    let n = usize::try_from(num).ok()?;
    let desc_bytes = 16 * n;
    let avail_bytes = 2 + 2 + 2 * n + 2; // flags, idx, ring, used_event
    let used_offset =
        (desc_bytes + avail_bytes).div_ceil(queue_align as usize) * queue_align as usize;
    let used_bytes = 2 + 2 + 8 * n + 2; // flags, idx, ring, avail_event
    Some(RingLayout {
        desc_offset: 0,
        avail_offset: desc_bytes,
        used_offset,
        total_bytes: used_offset + used_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_classification() {
        assert_eq!(classify_version(1), Some(MmioVersion::Legacy));
        assert_eq!(classify_version(2), Some(MmioVersion::Modern));
        assert_eq!(classify_version(0), None);
        assert_eq!(classify_version(3), None);
        assert_eq!(MAGIC, 0x7472_6976);
    }

    #[test]
    fn pfn_computation_and_refusals() {
        let q = queue_pfn(0x4000_0000, 4096, 4096).expect("valid");
        assert_eq!(q.pfn, 0x4_0000);
        assert!(queue_pfn(0x4000_1000, 4096, 8192).is_none(), "misaligned");
        assert!(
            queue_pfn(0x4000_0000, 2048, 4096).is_none(),
            "page too small"
        );
        assert!(queue_pfn(0x4000_0000, 4096, 0).is_none(), "zero align");
    }

    #[test]
    fn ring_layout_math() {
        // num=256: desc 4096, avail 518, used aligned to 8192,
        // used 2054 bytes.
        let l = ring_layout(256, 4096).expect("valid");
        assert_eq!(l.avail_offset, 4096);
        assert_eq!(l.used_offset, 8192);
        assert_eq!(l.total_bytes, 8192 + 2054);
        assert!(ring_layout(100, 4096).is_none());
        assert!(ring_layout(0, 4096).is_none());
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
pub mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_mmio_legacy() -> TestResult {
        if classify_version(1) != Some(MmioVersion::Legacy)
            || queue_pfn(0x8000_0000, 4096, 4096).map(|q| q.pfn) != Some(0x8_0000)
        {
            return TestResult::Fail("legacy mmio layout wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/virtio", smoke_mmio_legacy);
}
