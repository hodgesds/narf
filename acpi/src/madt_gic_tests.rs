// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! MADT GIC subtable + GTDT decoders against synthetic tables
//! shaped like QEMU `virt` ACPI output.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

fn header(sig: &[u8; 4], len: usize) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(sig);
    t.extend_from_slice(&(len as u32).to_le_bytes());
    t.resize(36, 0);
    t
}

fn gicc(uid: u32, mpidr: u64, gicr: u64) -> Vec<u8> {
    let mut e = alloc::vec![0u8; 80];
    e[0] = MADT_TYPE_GICC;
    e[1] = 80;
    e[4..8].copy_from_slice(&uid.to_le_bytes());
    e[8..12].copy_from_slice(&uid.to_le_bytes());
    e[12..16].copy_from_slice(&(GICC_ENABLED | GICC_GICR_VALID).to_le_bytes());
    e[56..60].copy_from_slice(&25u32.to_le_bytes()); // VGIC maintenance GSIV
    e[60..68].copy_from_slice(&gicr.to_le_bytes());
    e[68..76].copy_from_slice(&mpidr.to_le_bytes());
    e
}

fn smoke_madt_gic_parse() -> TestResult {
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_le_bytes()); // local APIC address
    body.extend_from_slice(&0u32.to_le_bytes()); // flags
    body.extend(gicc(0, 0x0000_0000, 0x080a_0000));
    body.extend(gicc(1, 0x0000_0100, 0x080c_0000));
    // GICD
    let mut d = alloc::vec![0u8; 24];
    d[0] = MADT_TYPE_GICD;
    d[1] = 24;
    d[8..16].copy_from_slice(&0x0800_0000u64.to_le_bytes());
    d[20] = 3; // GICv3
    body.extend(d);
    // GICR discovery range
    let mut r = alloc::vec![0u8; 16];
    r[0] = MADT_TYPE_GICR;
    r[1] = 16;
    r[4..12].copy_from_slice(&0x080a_0000u64.to_le_bytes());
    r[12..16].copy_from_slice(&0x0040_0000u32.to_le_bytes());
    body.extend(r);
    // ITS
    let mut i = alloc::vec![0u8; 20];
    i[0] = MADT_TYPE_GIC_ITS;
    i[1] = 20;
    i[8..16].copy_from_slice(&0x0808_0000u64.to_le_bytes());
    body.extend(i);
    // Unknown subtable is skipped by length.
    body.extend_from_slice(&[0x7f, 4, 0, 0]);

    let mut table = header(b"APIC", 36 + body.len());
    table.extend(body);
    let Some(gic) = parse_madt_gic(&table) else {
        return TestResult::Fail("synthetic MADT refused");
    };
    if gic.cpu_interfaces.len() != 2
        || !gic.cpu_interfaces[0].enabled()
        || gic.cpu_interfaces[1].mpidr != 0x100
        || gic.cpu_interfaces[1].gicr_base_address != 0x080c_0000
        || gic.cpu_interfaces[0].vgic_maintenance_interrupt != 25
    {
        return TestResult::Fail("GICC decode wrong");
    }
    match gic.distributor {
        Some(d) if d.physical_base_address == 0x0800_0000 && d.gic_version == 3 => {}
        _ => return TestResult::Fail("GICD decode wrong"),
    }
    if gic.redistributors.len() != 1
        || gic.redistributors[0].discovery_range_length != 0x0040_0000
        || gic.translators.len() != 1
        || gic.translators[0].physical_base_address != 0x0808_0000
    {
        return TestResult::Fail("GICR/ITS decode wrong");
    }
    if parse_madt_gic(b"XXXX").is_some() || parse_madt_gic(&table[..40]).is_some() {
        return TestResult::Fail("bad/short MADT accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/madt_gic", smoke_madt_gic_parse);

fn smoke_gtdt_parse() -> TestResult {
    let mut t = header(b"GTDT", 96);
    t.resize(96, 0);
    t[48..52].copy_from_slice(&29u32.to_le_bytes()); // secure EL1 GSIV
    t[52..56].copy_from_slice(&GTDT_ALWAYS_ON.to_le_bytes());
    t[56..60].copy_from_slice(&30u32.to_le_bytes()); // non-secure EL1
    t[64..68].copy_from_slice(&27u32.to_le_bytes()); // virtual
    t[72..76].copy_from_slice(&26u32.to_le_bytes()); // non-secure EL2
    let Some(g) = parse_gtdt(&t) else {
        return TestResult::Fail("synthetic GTDT refused");
    };
    if g.secure_el1_interrupt != 29
        || g.secure_el1_flags & GTDT_ALWAYS_ON == 0
        || g.non_secure_el1_interrupt != 30
        || g.virtual_timer_interrupt != 27
        || g.non_secure_el2_interrupt != 26
        || g.platform_timer_count != 0
    {
        return TestResult::Fail("GTDT decode wrong");
    }
    if parse_gtdt(&t[..60]).is_some() {
        return TestResult::Fail("short GTDT accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/madt_gic", smoke_gtdt_parse);

fn smoke_madt_gic_enabled_mpidrs() -> TestResult {
    // Issue #3222 P3: CPU discovery from GICC entries.
    let mk = |flags: u32, mpidr: u64| Gicc {
        flags,
        mpidr,
        ..Gicc::default()
    };
    let gic = MadtGic {
        cpu_interfaces: [
            mk(GICC_ENABLED, 0x0),
            mk(GICC_ONLINE_CAPABLE, 0x100),
            mk(0, 0x200),
            mk(GICC_ENABLED, 0x100),
            mk(GICC_ENABLED, 0x300),
        ]
        .into_iter()
        .collect(),
        ..MadtGic::default()
    };
    if gic.enabled_mpidrs(64) != alloc::vec![0x0, 0x100, 0x300] {
        return TestResult::Fail("enabled/online-capable MPIDRs wrong");
    }
    if gic.enabled_mpidrs(2) != alloc::vec![0x0, 0x100] {
        return TestResult::Fail("MPIDR cap not honoured");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/madt_gic", smoke_madt_gic_enabled_mpidrs);

fn smoke_madt_gic_redistributor_and_translator_lists() -> TestResult {
    // Issue #3222: GICR ranges + ITS ids for boot discovery.
    let gic = MadtGic {
        redistributors: [
            Gicr {
                discovery_range_base_address: 0x8000_0000,
                discovery_range_length: 0x20_0000,
            },
            Gicr {
                discovery_range_base_address: 0x9000_0000,
                discovery_range_length: 0,
            },
            Gicr {
                discovery_range_base_address: 0x8000_0000,
                discovery_range_length: 0x20_0000,
            },
        ]
        .into_iter()
        .collect(),
        translators: [
            GicIts {
                translation_id: 0,
                physical_base_address: 0xa000_0000,
            },
            GicIts {
                translation_id: 0,
                physical_base_address: 0xa000_0000,
            },
            GicIts {
                translation_id: 1,
                physical_base_address: 0xa100_0000,
            },
        ]
        .into_iter()
        .collect(),
        ..MadtGic::default()
    };
    if gic.redistributor_ranges(64) != alloc::vec![(0x8000_0000, 0x20_0000)] {
        return TestResult::Fail("zero-length/duplicate GICR ranges must drop");
    }
    if gic.translator_ids(64) != alloc::vec![0, 1] || gic.translator_ids(1) != alloc::vec![0] {
        return TestResult::Fail("ITS ids must dedupe and cap");
    }
    TestResult::Pass
}
kernel_test_in!(
    "acpi/madt_gic",
    smoke_madt_gic_redistributor_and_translator_lists
);

fn smoke_madt_gic_discovery_publication() -> TestResult {
    // #3222: publication is the ACPI-over-DT decision point. A
    // MADT without a usable distributor publishes nothing (DT
    // stands); a usable one publishes MADT + GTDT for consumers.
    __reset_discovery_for_test();
    if discovered().is_some() || discovered_gtdt().is_some() {
        return TestResult::Fail("discovery present before publish");
    }
    let no_gicd = MadtGic::default();
    if publish_discovery(no_gicd, Some(Gtdt::default())) {
        return TestResult::Fail("distributor-less MADT published");
    }
    if discovered().is_some() || discovered_gtdt().is_some() {
        return TestResult::Fail("refused publish leaked state");
    }
    let usable = MadtGic {
        cpu_interfaces: [Gicc {
            flags: GICC_ENABLED,
            mpidr: 0,
            ..Gicc::default()
        }]
        .into_iter()
        .collect(),
        distributor: Some(Gicd {
            gic_id: 0,
            physical_base_address: 0x0800_0000,
            system_vector_base: 0,
            gic_version: 3,
        }),
        redistributors: [Gicr {
            discovery_range_base_address: 0x080a_0000,
            discovery_range_length: 0x0040_0000,
        }]
        .into_iter()
        .collect(),
        translators: [GicIts {
            translation_id: 0,
            physical_base_address: 0x0808_0000,
        }]
        .into_iter()
        .collect(),
    };
    let gtdt = Gtdt {
        virtual_timer_interrupt: 27,
        ..Gtdt::default()
    };
    if !publish_discovery(usable, Some(gtdt)) {
        return TestResult::Fail("usable MADT refused");
    }
    match discovered() {
        Some(m)
            if m.distributor() == Some((0x0800_0000, 3))
                && m.enabled_mpidrs(64) == alloc::vec![0]
                && m.redistributor_ranges(64) == alloc::vec![(0x080a_0000, 0x0040_0000)]
                && m.translator_ids(64) == alloc::vec![0] => {}
        _ => return TestResult::Fail("published discovery wrong"),
    }
    if discovered_gtdt().map(|g| g.virtual_timer_interrupt) != Some(27) {
        return TestResult::Fail("published GTDT wrong");
    }
    __reset_discovery_for_test();
    TestResult::Pass
}
kernel_test_in!("acpi/madt_gic", smoke_madt_gic_discovery_publication);
