// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pure-data tests for modern feature negotiation (#4087).
//!
//! Regression pin: virtio-mmio blk used to read only the low
//! feature word and test it against the number 32 — bit 5
//! (`VIRTIO_BLK_F_RO`) — because `VIRTIO_F_VERSION_1` is a bit
//! *number* (32), not a mask. A read-write device was rejected as
//! legacy; a read-only one negotiated a garbage low word. These
//! tests pin the 64-bit semantics `negotiate_features` implements
//! for every transport that uses it.

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::{negotiate_features, VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1};

const VERSION_1: u64 = 1 << VIRTIO_F_VERSION_1;
const ACCESS_PLATFORM: u64 = 1 << VIRTIO_F_ACCESS_PLATFORM;
/// `VIRTIO_BLK_F_RO` — the bit the old low-word test actually read.
const BLK_F_RO: u64 = 1 << 5;

fn smoke_negotiate_features_requires_version_1() -> TestResult {
    let want = VERSION_1 | ACCESS_PLATFORM;
    // Read-write modern device: VERSION_1 offered, RO clear. The
    // old code rejected exactly this device.
    if negotiate_features(VERSION_1 | ACCESS_PLATFORM, want) != Some(want) {
        return TestResult::Fail("modern read-write device not negotiated in full");
    }
    // Read-only legacy device: RO set, VERSION_1 absent. The old
    // code accepted exactly this device.
    if negotiate_features(BLK_F_RO, want).is_some() {
        return TestResult::Fail("legacy read-only device accepted as modern");
    }
    if negotiate_features(0, want).is_some() {
        return TestResult::Fail("featureless device accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/mmio",
    smoke_negotiate_features_requires_version_1
);

fn smoke_negotiate_features_intersects_want() -> TestResult {
    let want = VERSION_1 | ACCESS_PLATFORM;
    // ACCESS_PLATFORM not offered: negotiate VERSION_1 alone, never
    // claim a feature the device did not offer.
    if negotiate_features(VERSION_1, want) != Some(VERSION_1) {
        return TestResult::Fail("unoffered ACCESS_PLATFORM claimed");
    }
    // Device-class bits outside `want` are not accepted.
    if negotiate_features(VERSION_1 | ACCESS_PLATFORM | BLK_F_RO, want) != Some(want) {
        return TestResult::Fail("unwanted device-class bit accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/mmio",
    smoke_negotiate_features_intersects_want
);

/// #4102: the shared PCI bring-up want-mask always carries VERSION_1,
/// ACCESS_PLATFORM and EVENT_IDX alongside the class bits, and
/// negotiation still intersects with what the device offered.
fn smoke_pci_bring_up_want_carries_transport_features() -> TestResult {
    let event_idx = 1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX;
    let want = crate::pci::bring_up_want(BLK_F_RO);
    if want != BLK_F_RO | VERSION_1 | ACCESS_PLATFORM | event_idx {
        return TestResult::Fail("bring_up_want dropped a transport feature");
    }
    if negotiate_features(VERSION_1 | event_idx, want) != Some(VERSION_1 | event_idx) {
        return TestResult::Fail("bring-up negotiation claimed unoffered features");
    }
    if negotiate_features(event_idx, want).is_some() {
        return TestResult::Fail("bring-up accepted a device without VERSION_1");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/mmio",
    smoke_pci_bring_up_want_carries_transport_features
);

/// #4104: the mmio bring-up want-mask carries the same transport
/// features as PCI, and negotiation still refuses a legacy device.
fn smoke_mmio_bring_up_want_carries_transport_features() -> TestResult {
    let event_idx = 1u64 << crate::pci::VIRTIO_RING_F_EVENT_IDX;
    let want = crate::VirtioMmioDevice::bring_up_want(BLK_F_RO);
    if want != BLK_F_RO | VERSION_1 | ACCESS_PLATFORM | event_idx {
        return TestResult::Fail("mmio bring_up_want dropped a transport feature");
    }
    if negotiate_features(VERSION_1 | ACCESS_PLATFORM, want)
        != Some(VERSION_1 | ACCESS_PLATFORM)
    {
        return TestResult::Fail("mmio negotiation claimed unoffered EVENT_IDX");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/mmio",
    smoke_mmio_bring_up_want_carries_transport_features
);
