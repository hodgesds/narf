// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/iommu/virtio-iommu.c.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/iommu/virtio-iommu.c

//! virtio-iommu-pci smokes — clean-room, sourced from VirtIO 1.2 §5.16.
//!
//! The PCI match table, the device config, and the wire form of the requests.

#![cfg(target_arch = "x86_64")]

use narf_io::iommu::ReservedRange;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::requests::reserved_ranges;
use super::{
    unattached_bypass, usable_iova_bits, IommuDeviceConfig, IommuOp, ReqAttach, ReqDetach, ReqMap,
    ReqProbe, ReqUnmap, VIRTIO_IOMMU_ATTACH_F_BYPASS, VIRTIO_IOMMU_F_BYPASS,
    VIRTIO_IOMMU_F_BYPASS_CONFIG, VIRTIO_IOMMU_F_DOMAIN_RANGE, VIRTIO_IOMMU_F_INPUT_RANGE,
    VIRTIO_IOMMU_F_MAP_UNMAP, VIRTIO_IOMMU_MAP_F_READ, VIRTIO_IOMMU_MAP_F_WRITE,
    VIRTIO_IOMMU_PCI_DEVICE, VIRTIO_IOMMU_PCI_VENDOR,
};

// ── Stage 1: PCI match + device-cfg decode ─────────────────────────

fn smoke_virtio_iommu_pci_match_table() -> TestResult {
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    super::register_pci_driver();
    let registered = registered_pci_drivers();
    let matched = registered.iter().any(|m| {
        matches!(
            m.kind,
            MatchKind::VendorDevice {
                vendor: VIRTIO_IOMMU_PCI_VENDOR,
                device: VIRTIO_IOMMU_PCI_DEVICE,
            }
        )
    });
    if !matched {
        return TestResult::Fail("virtio-iommu PCI match table missing 1AF4:1057");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_pci_match_table
);

fn smoke_virtio_iommu_pci_config_decode() -> TestResult {
    // Synthesised §5.16.4 wire image. Decode → re-encode must
    // reproduce the bytes verbatim.
    let cfg = IommuDeviceConfig {
        // Pin the bypass byte at +0x24: it used to fall outside
        // the truncated wire size and always decode as 0.
        bypass: 1,
        page_size_mask: 0x0000_0000_0000_F000, // 4 KiB only
        input_range_start: 0x0000_0000_0000_0000,
        input_range_end: 0x0000_FFFF_FFFF_FFFF,
        domain_range_start: 0,
        domain_range_end: 0xFFFF,
        probe_size: 64,
    };
    let bytes = cfg.encode();
    if bytes.len() != IommuDeviceConfig::WIRE_SIZE {
        return TestResult::Fail("encode wire size mismatch");
    }
    let back = match IommuDeviceConfig::decode(&bytes) {
        Some(c) => c,
        None => return TestResult::Fail("decode returned None"),
    };
    if back != cfg {
        return TestResult::Fail("config round-trip mismatch");
    }
    // Spot-check LE byte ordering of `probe_size` at +0x20.
    if bytes[0x20] != 64 || bytes[0x21] != 0 || bytes[0x22] != 0 || bytes[0x23] != 0 {
        return TestResult::Fail("probe_size LE encoding wrong");
    }
    // Short slice → None.
    if IommuDeviceConfig::decode(&bytes[..0x20]).is_some() {
        return TestResult::Fail("decode accepted short slice");
    }
    if bytes[0x24] != 1 {
        return TestResult::Fail("bypass byte not at +0x24");
    }
    // Pre-F_BYPASS_CONFIG config (through probe_size) still decodes.
    match IommuDeviceConfig::decode(&bytes[..0x24]) {
        Some(c) if c.bypass == 0 && c.probe_size == 64 => {}
        _ => return TestResult::Fail("short legacy config refused"),
    }
    // Blocking default: neither legacy F_BYPASS negotiated nor the
    // bypass byte set. The byte counts even unnegotiated (it is in
    // effect whenever offered).
    if unattached_bypass(0, 0)
        || !unattached_bypass(1u64 << VIRTIO_IOMMU_F_BYPASS, 0)
        || !unattached_bypass(0, 1)
        || !unattached_bypass(1u64 << VIRTIO_IOMMU_F_BYPASS_CONFIG, 1)
        || unattached_bypass(1u64 << VIRTIO_IOMMU_F_BYPASS_CONFIG, 0)
    {
        return TestResult::Fail("unattached_bypass polarity wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_pci_config_decode
);

/// A device that translates fewer addresses than the page tables hold gets no
/// address it would refuse, and one that the DMA domains do not fit is no
/// backend.
fn smoke_virtio_iommu_pci_usable_ranges() -> TestResult {
    let all = (1u64 << VIRTIO_IOMMU_F_MAP_UNMAP)
        | (1u64 << VIRTIO_IOMMU_F_INPUT_RANGE)
        | (1u64 << VIRTIO_IOMMU_F_DOMAIN_RANGE);
    let wide = IommuDeviceConfig {
        bypass: 0,
        page_size_mask: !0xfff,
        input_range_start: 0,
        input_range_end: u64::MAX,
        domain_range_start: 0,
        domain_range_end: u32::MAX,
        probe_size: 0,
    };
    let bits = |negotiated: u64, config: IommuDeviceConfig| usable_iova_bits(negotiated, &config);
    let narrow = IommuDeviceConfig {
        input_range_end: (1 << 39) - 1,
        ..wide
    };
    if bits(all, wide) != Some(48) || bits(all, narrow) != Some(39) {
        return TestResult::Fail("wrong width");
    }
    // A range that was not negotiated says nothing.
    if bits(1u64 << VIRTIO_IOMMU_F_MAP_UNMAP, narrow) != Some(48) || bits(0, wide).is_some() {
        return TestResult::Fail("features ignored");
    }
    let refused = [
        IommuDeviceConfig {
            page_size_mask: !0xffff,
            ..wide
        },
        IommuDeviceConfig {
            input_range_start: 0x10_0000,
            ..wide
        },
        IommuDeviceConfig {
            input_range_end: 0xffff,
            ..wide
        },
        IommuDeviceConfig {
            domain_range_end: 0xff,
            ..wide
        },
    ];
    if refused
        .into_iter()
        .any(|config| bits(all, config).is_some())
    {
        return TestResult::Fail("a device the DMA domains do not fit was taken");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_pci_usable_ranges
);

// ── Requests ───────────────────────────────────────────────────────

fn smoke_virtio_iommu_pci_opcode_values() -> TestResult {
    // §5.16.6 fixes the opcode numbers; pin them here.
    if IommuOp::Attach as u8 != 1 {
        return TestResult::Fail("ATTACH != 1");
    }
    if IommuOp::Detach as u8 != 2 {
        return TestResult::Fail("DETACH != 2");
    }
    if IommuOp::Map as u8 != 3 {
        return TestResult::Fail("MAP != 3");
    }
    if IommuOp::Unmap as u8 != 4 {
        return TestResult::Fail("UNMAP != 4");
    }
    if IommuOp::Probe as u8 != 5 {
        return TestResult::Fail("PROBE != 5");
    }
    for v in [1u8, 2, 3, 4, 5] {
        match IommuOp::from_raw(v) {
            Some(op) if op as u8 == v => {}
            _ => return TestResult::Fail("from_raw round-trip failed"),
        }
    }
    if IommuOp::from_raw(0).is_some() {
        return TestResult::Fail("from_raw(0) not None");
    }
    if IommuOp::from_raw(6).is_some() {
        return TestResult::Fail("from_raw(6) not None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_pci_opcode_values
);

/// Each request byte for byte as `struct virtio_iommu_req_*` without its tail
/// has it (Linux v7.4 `include/uapi/linux/virtio_iommu.h`): a head of four
/// bytes, then the fields. A device reads them by offset, so a round trip
/// through our own decoder would prove nothing.
fn smoke_virtio_iommu_pci_requests_have_the_wire_form() -> TestResult {
    let attach = ReqAttach {
        domain: 0x0403_0201,
        endpoint: 0x0807_0605,
        flags: VIRTIO_IOMMU_ATTACH_F_BYPASS,
    };
    if attach.encode() != [1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0, 0, 0, 0, 0] {
        return TestResult::Fail("ATTACH");
    }
    let detach = ReqDetach {
        domain: 0x0403_0201,
        endpoint: 0x0807_0605,
    };
    if detach.encode() != [2, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0] {
        return TestResult::Fail("DETACH");
    }
    let map = ReqMap {
        domain: 0x0403_0201,
        virt_start: 0x1000,
        virt_end: 0x1FFF,
        phys_start: 0x8000_0000,
        flags: VIRTIO_IOMMU_MAP_F_READ | VIRTIO_IOMMU_MAP_F_WRITE,
    };
    let mut want = [0u8; 36];
    want[0] = 3;
    want[4..8].copy_from_slice(&[1, 2, 3, 4]);
    want[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    want[16..24].copy_from_slice(&0x1FFFu64.to_le_bytes());
    want[24..32].copy_from_slice(&0x8000_0000u64.to_le_bytes());
    want[32] = 3;
    if map.encode() != want {
        return TestResult::Fail("MAP");
    }
    let unmap = ReqUnmap {
        domain: 0x0403_0201,
        virt_start: 0x1000,
        virt_end: 0x1FFF,
    };
    let mut want = [0u8; 28];
    want[0] = 4;
    want[4..8].copy_from_slice(&[1, 2, 3, 4]);
    want[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
    want[16..24].copy_from_slice(&0x1FFFu64.to_le_bytes());
    if unmap.encode() != want {
        return TestResult::Fail("UNMAP");
    }
    let mut want = [0u8; 72];
    want[0] = 5;
    want[4..8].copy_from_slice(&[5, 6, 7, 8]);
    let probe = ReqProbe {
        endpoint: 0x0807_0605,
    };
    if probe.encode() != want {
        return TestResult::Fail("PROBE");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_pci_requests_have_the_wire_form
);

/// One property as the device writes it.
fn property(kind: u16, len: u16, value: &[u8]) -> alloc::vec::Vec<u8> {
    let mut bytes = alloc::vec::Vec::new();
    bytes.extend_from_slice(&kind.to_le_bytes());
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(value);
    bytes
}

/// The value of a `VIRTIO_IOMMU_PROBE_T_RESV_MEM`.
fn resv_mem(subtype: u8, start: u64, last: u64) -> [u8; 20] {
    let mut value = [0u8; 20];
    value[0] = subtype;
    value[4..12].copy_from_slice(&start.to_le_bytes());
    value[12..20].copy_from_slice(&last.to_le_bytes());
    value
}

/// What the answer to a PROBE says of an endpoint's addresses, byte for byte
/// as `struct virtio_iommu_probe_resv_mem` has it. An answer that cannot be
/// read is not the answer of an endpoint that may use every address.
fn smoke_virtio_iommu_pci_reads_reserved_ranges() -> TestResult {
    let msi = property(1, 20, &resv_mem(1, 0xfee0_0000, 0xfeef_ffff));
    let reserved = property(1, 20, &resv_mem(0, 0x1000, 0x1fff));
    // A subtype that is not known reserves too, and the four high bits of a
    // type are not part of it.
    let unknown = property(0xf001, 20, &resv_mem(9, 0x3000, u64::MAX));
    let other = property(7, 3, &[0xff; 3]);
    let mut answer = [&msi[..], &other[..], &reserved[..], &unknown[..]].concat();
    let range = |start, last, msi| ReservedRange { start, last, msi };
    let want = [
        range(0xfee0_0000, 0xfeef_ffff, true),
        range(0x1000, 0x1fff, false),
        range(0x3000, u64::MAX, false),
    ];
    // Up to the end, and up to a property of type 0 with anything behind it.
    if reserved_ranges(&answer).as_deref() != Some(&want[..]) {
        return TestResult::Fail("ranges");
    }
    answer.extend_from_slice(&[0, 0, 0xff, 0xff, 1, 0]);
    if reserved_ranges(&answer).as_deref() != Some(&want[..]) {
        return TestResult::Fail("the end of the list");
    }
    if reserved_ranges(&[0; 512]) != Some(alloc::vec::Vec::new()) {
        return TestResult::Fail("an endpoint without properties");
    }
    let bad = [
        ("a value that is cut off", msi[..23].to_vec()),
        (
            "a value that is too short",
            property(1, 19, &resv_mem(0, 0x1000, 0x1fff)[..19]),
        ),
        (
            "a range that ends before it starts",
            property(1, 20, &resv_mem(0, 0x2000, 0x1fff)),
        ),
    ];
    for (what, answer) in bad {
        if reserved_ranges(&answer).is_some() {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_pci_reads_reserved_ranges
);

fn smoke_virtio_iommu_pci_live_probe() -> TestResult {
    use crate::iommu_pci;
    // The endpoint that the next test attaches.
    match iommu_pci::with_controller(|c| c.probe_endpoint(0)) {
        None => TestResult::Skip("no virtio-iommu-pci device on this run"),
        Some(Ok(ranges)) if ranges.iter().all(|r| r.start <= r.last) => TestResult::Pass,
        Some(Ok(_)) => TestResult::Fail("a range that ends before it starts"),
        Some(Err(_)) => TestResult::Fail("the device did not answer a PROBE"),
    }
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_pci_live_probe
);

fn smoke_virtio_iommu_pci_live_attach_map_unmap_detach() -> TestResult {
    use crate::iommu_pci;
    if !iommu_pci::is_probed() {
        return TestResult::Skip("no virtio-iommu-pci device on this run");
    }
    let r: Option<Result<(), ()>> = iommu_pci::with_controller(|c| {
        let s_attach = c.attach(1, 0).map_err(|_| ())?;
        if s_attach != iommu_pci::STATUS_OK {
            return Err(());
        }
        let s_map = c
            .map(1, 0x1_0000, 0x1_0FFF, 0x1000_0000, 0)
            .map_err(|_| ())?;
        if s_map != iommu_pci::STATUS_OK {
            return Err(());
        }
        let s_unmap = c.unmap(1, 0x1_0000, 0x1_0FFF).map_err(|_| ())?;
        if s_unmap != iommu_pci::STATUS_OK {
            return Err(());
        }
        let s_det = c.detach(1, 0).map_err(|_| ())?;
        if s_det != iommu_pci::STATUS_OK {
            return Err(());
        }
        Ok(())
    });
    match r {
        Some(Ok(())) => TestResult::Pass,
        Some(Err(_)) => TestResult::Fail("non-OK status from device"),
        None => TestResult::Skip("controller missing"),
    }
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_pci_live_attach_map_unmap_detach
);
