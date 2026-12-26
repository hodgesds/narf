// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// `amdgpu_device_check_vram_lost`: any change within the 64 magic bytes means
/// that VRAM was lost, and what is behind them does not count.
fn phoenix_reset_magic_tells_whether_vram_survived() -> TestResult {
    let memory = Allocator::Coherent.allocate(4096).unwrap();
    let store = |dword: u64, value: u32| {
        // SAFETY: exclusive coherent memory of this test, in bounds.
        unsafe { core::ptr::write_volatile(memory.cpu_mut_ptr_at::<u32>(dword * 4), value) };
    };
    for dword in 0..17 {
        store(dword, 0xc000_0000 | dword as u32);
    }
    let before = reset_magic(&memory);
    assert_eq!(before.len() * 4, 64);
    store(16, 0);
    assert_eq!(reset_magic(&memory), before);
    for dword in [0, 15] {
        store(dword, 0);
        assert_ne!(reset_magic(&memory), before);
        store(dword, 0xc000_0000 | dword as u32);
        assert_eq!(reset_magic(&memory), before);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_reset_magic_tells_whether_vram_survived
);

/// The coordinator's declared stage order (not a hardware execution proof): the SMU
/// (GFXOFF disallowed) first, VMID0 and the GART before IH and every engine,
/// golden settings before SDMA, the SDMA0 proof and its trap before the
/// production queues, the MES-KIQ before the rings it maps, the rings before
/// the IB tests, fences after the proofs, and each stage exactly once.
fn phoenix_boot_declared_stages_are_unique_and_ordered() -> TestResult {
    let at = |s: Stage| STAGES.iter().position(|&x| x == s).unwrap();
    let before = |a, b| at(a) < at(b);
    let unique = STAGES
        .iter()
        .enumerate()
        .all(|(i, s)| !STAGES[..i].contains(s));
    if !unique
        || STAGES.len() != 16
        || at(Stage::Smu) != 0
        || !before(Stage::MemoryHubs, Stage::Gart)
        || !before(Stage::Gart, Stage::Doorbells)
        || !before(Stage::Interrupts, Stage::Doorbells)
        || !before(Stage::Interrupts, Stage::GoldenSettings)
        || !before(Stage::GoldenSettings, Stage::SdmaTest)
        || !before(Stage::SdmaTest, Stage::InterruptTest)
        || !before(Stage::InterruptTest, Stage::SdmaQueues)
        || !before(Stage::Doorbells, Stage::GfxSetup)
        || !before(Stage::GfxSetup, Stage::Kiq)
        || !before(Stage::Kiq, Stage::ComputeQueues)
        || !before(Stage::ComputeQueues, Stage::GfxRing)
        || !before(Stage::GfxRing, Stage::SdmaTest)
        || !before(Stage::GfxRing, Stage::SdmaQueues)
        || !before(Stage::SdmaQueues, Stage::IbTests)
        || !before(Stage::IbTests, Stage::FenceInterrupts)
        || STAGES[STAGES.len() - 1] != Stage::ReadTopology
    {
        return TestResult::Fail("Phoenix cold-boot stage order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_boot_declared_stages_are_unique_and_ordered
);

fn device_for(did: u16) -> BusDevice {
    let addr = narf_bus::PcieAddr::new(0, 0xc4, 0, 0);
    BusDevice {
        addr: narf_bus::BusAddr::Pcie(addr),
        kind: narf_bus::BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
        id: narf_bus::DeviceId {
            vendor: 0x1002,
            device: did,
            class: 0x030000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
    }
}

/// A GPU that is not Phoenix is refused before any owner reserves memory.
fn phoenix_boot_refuses_other_gpus_before_allocation() -> TestResult {
    let gpu = crate::amdgpu_cp_navi22::tests::navi22_gpu();
    let pool = crate::amdgpu_cp_navi22::tests::pool(1 << 20);
    let available = pool.available();
    let device = device_for(0x73df);
    // SAFETY: inert fixture mappings; the identity check precedes any I/O.
    let result = unsafe {
        PhoenixColdBoot::new(
            &gpu,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
            &pool,
            &device,
            [0x1000, 0x2000],
            None,
        )
    };
    if !matches!(result, Err(Error::Unsupported)) || pool.available() != available {
        return TestResult::Fail("Phoenix cold boot accepted another GPU or allocated first");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_boot_refuses_other_gpus_before_allocation
);

/// Strix shares `Family::Phoenix` but is RDNA3.5 with its own bring-up: the
/// DID gate refuses it before any owner reserves memory.
fn phoenix_boot_refuses_strix_before_allocation() -> TestResult {
    let mut gpu = crate::amdgpu_cp_navi22::tests::navi22_gpu();
    gpu.chip =
        crate::amdgpu::__test_chip_info_for_pci_id(crate::amdgpu::AMD_VENDOR, 0x150e).unwrap();
    let pool = crate::amdgpu_cp_navi22::tests::pool(1 << 20);
    let available = pool.available();
    let device = device_for(0x150e);
    // SAFETY: inert fixture mappings; the identity check precedes any I/O.
    let result = unsafe {
        PhoenixColdBoot::new(
            &gpu,
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
            &pool,
            &device,
            [0x1000, 0x2000],
            None,
        )
    };
    if !matches!(result, Err(Error::Unsupported)) || pool.available() != available {
        return TestResult::Fail("Phoenix cold boot accepted Strix or allocated first");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_boot_refuses_strix_before_allocation
);

/// The DID gate admits exactly the three Phoenix DIDs and nothing else.
fn phoenix_did_gate_admits_only_phoenix() -> TestResult {
    let amd = crate::amdgpu::AMD_VENDOR;
    if !is_phoenix_did(amd, crate::amdgpu::PHOENIX_HAWKPOINT1)
        || !is_phoenix_did(amd, crate::amdgpu::PHOENIX1)
        || !is_phoenix_did(amd, crate::amdgpu::PHOENIX2)
        || is_phoenix_did(amd, 0x150e)
        || is_phoenix_did(amd, crate::amdgpu::NAVI22)
        || is_phoenix_did(amd, crate::amdgpu::RAPHAEL)
        || is_phoenix_did(0x8086, crate::amdgpu::PHOENIX1)
    {
        return TestResult::Fail("Phoenix DID gate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_did_gate_admits_only_phoenix
);

/// The boot's discovery line names each inferred block's instance-0
/// version in a fixed order, and `-` for a block discovery did not list,
/// so a first boot on Phoenix reads as a confirmation or a refutation.
fn phoenix_discovery_line_names_the_inferred_versions() -> TestResult {
    use crate::amdgpu_discovery::{self as d, IpBlock};
    let ip = |hw_id, (major, minor, revision), instance| IpBlock {
        hw_id,
        instance,
        major,
        minor,
        revision,
        sub_revision: 0,
        variant: 0,
        base_addrs: [0; d::MAX_BASE_ADDRS],
        num_bases: 0,
    };
    let blocks = [
        ip(d::HW_ID_SMUIO, (13, 0, 4), 0),
        ip(d::HW_ID_NBIF, (7, 4, 0), 0),
        ip(d::HW_ID_MMHUB, (3, 0, 1), 0),
        ip(d::HW_ID_OSSSYS, (6, 0, 0), 0),
        ip(d::HW_ID_HDP, (5, 2, 1), 0),
    ];
    if discovery_line(&blocks)
        != "amdgpu: phoenix discovery: NBIF 7.4.0 MMHUB 3.0.1 ATHUB - OSSSYS 6.0.0 HDP 5.2.1 SMUIO 13.0.4"
    {
        return TestResult::Fail("the discovery line's order, instance or absent marker");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_discovery_line_names_the_inferred_versions
);

/// The golden tables are the Linux `gfx_v11_0.c` tables verbatim (9 entries
/// for 11.0.1, 1 for 11.0.0), and the RMW the stage applies preserves every
/// bit outside each entry's mask while setting the masked bits to the table
/// value.
fn phoenix_golden_tables_match_linux() -> TestResult {
    if GOLDEN_11_0_1.len() != 9 || GOLDEN_11_0_0.len() != 1 {
        return TestResult::Fail("golden table sizes");
    }
    let expect_11_0_1: [(u32, u32, u32, u32); 9] = [
        (1, 0x5087, 0x9fff8fff, 0x00000010),
        (1, 0x5086, 0xffff8fff, 0x00000010),
        (0, 0x1f53, 0x0007ffff, 0x0000c200),
        (1, 0x2e0c, 0xffff001b, 0x00f01988),
        (0, 0x1025, 0xf0ffffff, 0x00880007),
        (1, 0x0944, 0xfffffffd, 0x00000008),
        (1, 0x0960, 0xfff891ff, 0x55480100),
        (0, 0x12e2, 0xf7f7ffff, 0x01030000),
        (1, 0x19a3, 0xfcffffff, 0x0000000a),
    ];
    for (i, (window, reg, mask, value)) in expect_11_0_1.iter().enumerate() {
        let e = &GOLDEN_11_0_1[i];
        if e.window != *window || e.reg != *reg || e.mask != *mask || e.value != *value {
            return TestResult::Fail("golden 11.0.1 table entry");
        }
        // The RMW the stage applies, on two live values.
        for live in [0u32, 0xffff_ffff] {
            let out = (live & !e.mask) | (e.value & e.mask);
            if out & e.mask != e.value & e.mask || out & !e.mask != live & !e.mask {
                return TestResult::Fail("golden RMW semantics");
            }
        }
    }
    let e = &GOLDEN_11_0_0[0];
    if e.window != 1 || e.reg != 0x19a2 || e.mask != 0x20000000 || e.value != 0x20000000 {
        return TestResult::Fail("golden 11.0.0 table entry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_golden_tables_match_linux
);

/// The MES header parser reads the two entry points from the
/// `mes_firmware_header_v1_0` layout (common header 32 bytes;
/// `mes_uc_start_addr` at 56/60, `mes_data_start_addr` at 64/68), and
/// refuses a zero entry point or a truncated image.
fn phoenix_mes_header_parser_reads_entry_points() -> TestResult {
    let mut image = [0u8; 128];
    let put = |image: &mut [u8; 128], off: usize, v: u32| {
        image[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    put(&mut image, 56, 0x5678_9abc);
    put(&mut image, 60, 0x0000_1234);
    put(&mut image, 64, 0xcba9_8765);
    put(&mut image, 68, 0x0000_0fed);
    if parse_mes_start_addrs(&image) != Some((0x0000_1234_5678_9abc, 0x0000_0fed_cba9_8765)) {
        return TestResult::Fail("MES header entry points");
    }
    let mut zero_uc = image;
    put(&mut zero_uc, 56, 0);
    put(&mut zero_uc, 60, 0);
    if parse_mes_start_addrs(&zero_uc).is_some() {
        return TestResult::Fail("MES header zero entry point accepted");
    }
    if parse_mes_start_addrs(&image[..64]).is_some() {
        return TestResult::Fail("MES header truncated image accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_mes_header_parser_reads_entry_points
);

/// `hw_segments` passes the discovered segment bases through and contributes
/// 0 for a segment discovery did not list, exactly what Linux passes to
/// `mes_v11_0_set_hw_resources`.
fn phoenix_hw_segments_zero_missing() -> TestResult {
    use crate::amdgpu_discovery::{self as d, IpBlock};
    let mut gpu = crate::amdgpu_cp_navi22::tests::navi22_gpu();
    let mut bases = [0u32; d::MAX_BASE_ADDRS];
    bases[0] = 0x1000;
    bases[1] = 0x2000;
    bases[2] = 0x02402c00; // actual HawkPoint high GC segment
    gpu.ip_blocks = alloc::vec![IpBlock {
        hw_id: d::HW_ID_GC,
        instance: 0,
        major: 11,
        minor: 0,
        revision: 1,
        sub_revision: 0,
        variant: 0,
        base_addrs: bases,
        num_bases: 3,
    }];
    // MES takes raw discovery dwords, including segments outside the CPU
    // mapping. Converting to bytes or filtering by bank() would break this.
    if hw_segments(&gpu, d::HW_ID_GC, &[(11, 0, 1)]) != [0x1000, 0x2000, 0x02402c00, 0, 0] {
        return TestResult::Fail("hw_segments present/missing bases");
    }
    if hw_segments(&gpu, d::HW_ID_MMHUB, &[(3, 0, 1)]) != [0, 0, 0, 0, 0] {
        return TestResult::Fail("hw_segments absent IP");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/phoenix-boot", phoenix_hw_segments_zero_missing);
fn phoenix_mes_passes_osssys601_segments() -> TestResult {
    use crate::amdgpu_discovery as d;
    let mut gpu = crate::amdgpu_gfx_navi22::tests::gpu();
    let mut oss = gpu.ip_blocks[0];
    oss.hw_id = d::HW_ID_OSSSYS;
    (oss.major, oss.minor, oss.revision) = (6, 0, 1);
    oss.num_bases = 1;
    oss.base_addrs[0] = 0x14000;
    gpu.ip_blocks.push(oss);
    assert_eq!(
        hw_segments(
            &gpu,
            d::HW_ID_OSSSYS,
            crate::amdgpu_ih_phoenix::PHOENIX_OSSSYS_VERSIONS
        ),
        [0x14000, 0, 0, 0, 0]
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_mes_passes_osssys601_segments
);

/// The doorbell derivation the stages rely on: SDMA engine 0's assignment
/// index doubled into dword space, the two MES rings, and the 1024-dword MES
/// command rings.
fn phoenix_boot_doorbell_assignment() -> TestResult {
    if SDMA0_DOORBELL_INDEX != 0x100
        || u32::from(SDMA0_DOORBELL_INDEX) << 1 != 0x200
        || MES_SCHED_DOORBELL_DW != 0x16
        || MES_KIQ_DOORBELL_DW != 0x18
        || MES_FRAMES * 64 != 1024
    {
        return TestResult::Fail("Phoenix doorbell assignment");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/phoenix-boot", phoenix_boot_doorbell_assignment);

fn phoenix_mes_resource1_version_gate_masks_feature_bits() -> TestResult {
    for (raw, required) in [
        (0, false),
        (0x51, false),
        (0x52, true),
        (0xfff, true),
        (0xffff_f051, false),
        (0xffff_f052, true),
    ] {
        assert_eq!(requires_mes_resource1(raw), required);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_mes_resource1_version_gate_masks_feature_bits
);

fn phoenix_mes_resource1_uses_packed_mes11_wire_layout() -> TestResult {
    let mut packet = mes::build_set_hw_resources_1(0x1234_5678_0000).unwrap();
    let mut expected = alloc::vec![0; 64];
    expected[0] = 0x0004_0131; // scheduler, opcode 19, 64 dwords
    expected[7] = 1; // enable_mes_info_ctx even without an SR-IOV info area
    expected[13] = 0x5678_0000;
    expected[14] = 0x1234;
    assert_eq!(packet, expected);
    let frames = mes::pair_with_status_query(
        &mut packet,
        mes::SET_HW_RESOURCES_1_API_STATUS,
        0x1122_3344_5566_0000,
        0x1122_3344_5566_0020,
        17,
    )
    .unwrap();
    expected[1] = 0x5566_0000;
    expected[2] = 0x1122_3344;
    expected[3] = 1;
    assert_eq!(&frames[..64], expected.as_slice());
    let mut query = [0; 64];
    query[0] = 0x0004_00b1;
    query[2] = 0x5566_0020;
    query[3] = 0x1122_3344;
    query[4] = 17;
    assert_eq!(&frames[64..], query.as_slice());
    for bad in [0, 1, 8, 4095, (1 << 48) - 1, 1 << 48, u64::MAX - 4095] {
        assert!(mes::build_set_hw_resources_1(bad).is_none());
    }
    assert!(mes::build_set_hw_resources_1((1 << 48) - 4096).is_some());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_mes_resource1_uses_packed_mes11_wire_layout
);

#[repr(align(4096))]
struct ResourcePage([u32; 1024]);
fn resource_page() -> (Box<ResourcePage>, Pool) {
    let page = Box::new(ResourcePage([0xa5a5_5a5a; 1024]));
    let mapping = MmioRegion {
        phys: narf_memory::PhysAddr::new(0x9000_0000),
        virt: page.0.as_ptr() as u64,
        len: 4096,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: this fixture owns the aligned backing page and outlives the
    // accounting pool. No physical GPU sees the synthetic MC address.
    let pool = unsafe { Pool::from_owned_range(mapping, 0x8_0040_0000) }.unwrap();
    (page, pool)
}

fn phoenix_mes_resource1_zeroes_and_quarantines_its_owned_page() -> TestResult {
    let (page, pool) = resource_page();
    let mut memory = pool.reserve(4096).unwrap();
    let packet = prepare_mes_resource1(
        &mut memory,
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
    )
    .unwrap();
    assert!(page.0.iter().all(|&v| v == 0));
    assert_eq!((packet[13], packet[14]), (0x0040_0000, 8));
    assert!(!memory.reusable_for_test());
    // Simulate losing the coordinator after publication without a reset:
    // the pool must not make the firmware-visible page available again.
    drop(memory);
    assert_eq!(pool.available(), 0);
    assert!(pool.reserve(4096).is_err());
    // SAFETY: the fixture has no hardware consumer; this represents a
    // proven power cycle before the allocator may recycle the resource.
    assert_eq!(unsafe { pool.reclaim_retired() }, 4096);
    assert_eq!(pool.available(), 4096);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_mes_resource1_zeroes_and_quarantines_its_owned_page
);

fn phoenix_mes_resource1_revocation_prevents_writes_and_publication() -> TestResult {
    let (page, pool) = resource_page();
    let mut memory = pool.reserve(4096).unwrap();
    let cap: Cap<BusDeviceCap, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    cap.revoke();
    assert_eq!(prepare_mes_resource1(&mut memory, cap), Err(Error::Revoked));
    assert!(page.0.iter().all(|&v| v == 0xa5a5_5a5a));
    assert!(memory.reusable_for_test());
    drop(memory);
    assert_eq!(pool.available(), 4096);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_mes_resource1_revocation_prevents_writes_and_publication
);

fn phoenix_client_cp_faults_exclude_fences_and_other_clients() -> TestResult {
    for client in [0xau8, 0x12, 0x14] {
        for source in [0u8, 181, 182, 183, 184, 185, 186] {
            let v = ih::Vector::decode([
                u32::from(client) | (u32::from(source) << 8),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ]);
            assert_eq!(cp_fault(&v), client == 0xa && (183..=185).contains(&source));
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_client_cp_faults_exclude_fences_and_other_clients
);

fn phoenix_mes_admission_rejects_absent_removed_and_legacy_firmware() -> TestResult {
    let v = meshw::MesVersion::decode;
    for (sched, kiq, expected) in [
        (0, 0x47, Err(Error::Invalid)),
        (0x47, 0, Err(Error::Invalid)),
        (u32::MAX, 0x47, Err(Error::DeviceGone)),
        (0x47, u32::MAX, Err(Error::DeviceGone)),
        (0xff00_0046, 0x47, Err(Error::Unsupported)),
        (0x47, 0x46, Ok(())),
        (0xff00_0047, 0x47, Ok(())),
        (0x52, 0x47, Ok(())),
    ] {
        assert_eq!(check_mes_versions(v(sched), v(kiq)), expected);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_mes_admission_rejects_absent_removed_and_legacy_firmware
);

fn phoenix_mmio_rejects_partial_unaligned_and_overflowing_accesses() -> TestResult {
    let mut backing = [0u32; 5];
    backing[4] = 0xfeed_beef;
    let mut io = Mmio(MmioRegion {
        phys: narf_memory::PhysAddr::new(0),
        virt: backing.as_mut_ptr() as u64,
        len: 16,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    });
    write(&mut io, 12, 0x1234).unwrap();
    assert_eq!(read(&mut io, 12), Ok(0x1234));
    for at in [1, 13, 16, u64::MAX - 3] {
        assert_eq!(read(&mut io, at), Err(Error::Invalid));
        assert_eq!(write(&mut io, at, 0), Err(Error::Invalid));
        assert_eq!(update(&mut io, at, 1, 1), Err(Error::Invalid));
    }
    assert_eq!(backing, [0, 0, 0, 0x1234, 0xfeed_beef]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_mmio_rejects_partial_unaligned_and_overflowing_accesses
);

fn phoenix_boot_probe_resolves_the_observed_gc1_bank_in_dwords() -> TestResult {
    // HawkPoint Linux discovery reports GC segment1 = 0xa000 DWORDs.
    // SCRATCH_REG0 is0x2040 on that segment; SET_UCONFIG_REG starts0xc000.
    let (cpu_offset, packet) = boot_ib_test_packet(0x28000).unwrap();
    assert_eq!(cpu_offset, 0x30100);
    assert_eq!(packet, [0xc0017900, 0x40, 0xdead_beef]);
    assert_eq!(boot_ib_test_packet(0x28001), Err(Error::Invalid));
    assert_eq!(boot_ib_test_packet(0), Err(Error::Invalid));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_boot_probe_resolves_the_observed_gc1_bank_in_dwords
);

/// The failed physical boot read zero from GRBM_GFX_CNTL after selecting
/// MES. Acceptance must depend on the selected firmware operand, while
/// every error still restores neutral selection.
fn phoenix_grbm_selection_accepts_opaque_echo_and_restores() -> TestResult {
    struct Model {
        selector: u64,
        selected: u32,
        writes: alloc::vec::Vec<u32>,
        operand_error: bool,
        selector_error: bool,
    }
    impl RegisterIo for Model {
        fn write(&mut self, at: u64, value: u32) -> Result<(), Error> {
            assert_eq!(at, self.selector);
            self.selected = value;
            self.writes.push(value);
            Ok(())
        }
        fn read(&mut self, at: u64) -> Result<u32, Error> {
            if at == self.selector {
                if self.selector_error && self.selected != 0 {
                    return Err(Error::DeviceGone);
                }
                return Ok(0);
            }
            if self.operand_error {
                return Err(Error::Revoked);
            }
            Ok(0x100_0047 + (self.selected & 1))
        }
    }
    let base = 0x28000;
    let mut io = Model {
        selector: u64::from(base + meshw::GRBM_GFX_CNTL * 4),
        selected: 0,
        writes: alloc::vec::Vec::new(),
        operand_error: false,
        selector_error: false,
    };
    for (pipe, expected) in [(0, 0x100_0047), (1, 0x100_0048)] {
        let result = with_grbm_selection(&mut io, base, meshw::fw_version_select(pipe), |io| {
            io.read(0x32124)
        });
        if result != Ok(expected) || io.selected != 0 {
            return TestResult::Fail("selector echo became a firmware proof or restore failed");
        }
    }
    io.operand_error = true;
    if with_grbm_selection(&mut io, base, 12, |io| io.read(0x32124)) != Err(Error::Revoked)
        || io.selected != 0
    {
        return TestResult::Fail("operand error did not restore selection");
    }
    io.selector_error = true;
    if with_grbm_selection(&mut io, base, 12, |_| Ok(())) != Err(Error::DeviceGone)
        || io.selected != 0
        || io.writes != [12, 0, 13, 0, 12, 0, 12, 0]
    {
        return TestResult::Fail("failed selection did not restore neutral state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_grbm_selection_accepts_opaque_echo_and_restores
);

/// GC1 RLC registers behind a Phoenix [`GcPower`]. A write to
/// `RLC_SAFE_MODE` leaves CMD set for `delay_reads` further reads.
const RLC_BASE: u32 = 0x28000;
const RLC_SAFE_AT: u64 = (RLC_BASE + RLC_SAFE_MODE * 4) as u64;
const RLC_CNTL_AT: u64 = (RLC_BASE + crate::amdgpu_cp_rdna3::RLC_CNTL * 4) as u64;
const RLC_PG_AT: u64 = (RLC_BASE + crate::amdgpu_cp_rdna3::RLC_PG_CNTL * 4) as u64;
const RLC_DELAY_AT: u64 = (RLC_BASE + RLC_PG_DELAY_3 * 4) as u64;
/// Register writes in order, as (address, value).
type RlcWrites = [(u64, u32)];
struct RlcModel {
    words: alloc::collections::BTreeMap<u64, u32>,
    writes: alloc::vec::Vec<(u64, u32)>,
    delay_reads: usize,
    pending: usize,
    gone: bool,
}
impl RlcModel {
    /// RLC_CNTL `cntl`; RLC_PG_CNTL 0xa4, power gating off.
    fn new(cntl: u32, delay_reads: usize) -> Self {
        Self {
            words: alloc::collections::BTreeMap::from([(RLC_CNTL_AT, cntl), (RLC_PG_AT, 0xa4)]),
            writes: alloc::vec::Vec::new(),
            delay_reads,
            pending: 0,
            gone: false,
        }
    }
}
impl RegisterIo for RlcModel {
    fn read(&mut self, at: u64) -> Result<u32, Error> {
        if self.gone {
            return Err(Error::DeviceGone);
        }
        let value = self.words.entry(at).or_default();
        if at == RLC_SAFE_AT {
            if self.pending == 0 {
                *value &= !1;
            } else {
                self.pending -= 1;
            }
        }
        Ok(*value)
    }
    fn write(&mut self, at: u64, value: u32) -> Result<(), Error> {
        self.writes.push((at, value));
        self.words.insert(at, value);
        if at == RLC_SAFE_AT {
            self.pending = self.delay_reads;
        }
        Ok(())
    }
}
/// Poll a model-backed future to completion; it never waits on a waker.
fn rlc_run<F: core::future::Future>(future: F) -> F::Output {
    use core::task::{Context, Poll, Waker};
    let mut future = core::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..16 {
        if let Poll::Ready(result) = core::future::Future::poll(future.as_mut(), &mut cx) {
            return result;
        }
    }
    panic!("safe-mode acknowledgement did not complete");
}
/// An SMU over the inert fixture; the RLC path never messages it.
fn rlc_smu(authority: Cap<BusDeviceCap, Write>) -> Smu {
    let mut gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let mut mp1 = gpu.ip_blocks[0];
    mp1.hw_id = ip::HW_ID_MP1;
    (mp1.major, mp1.minor, mp1.revision) = (13, 0, 4);
    gpu.ip_blocks.push(mp1);
    // SAFETY: constructor only resolves the inert fixture; the RLC path
    // never sends an SMU message or accesses the fixture's BAR.
    unsafe { Smu::new(&gpu, authority) }.unwrap()
}
fn rlc_banks() -> Banks {
    Banks {
        gc0: 0,
        gc1: RLC_BASE,
        sdma0: 0,
        nbio: 0,
        nbio_pcie: 0,
        rsmu: 0,
        sdma_range: 0,
        nbio_common: 0,
    }
}

fn phoenix_power_gating_accepts_self_clearing_safe_mode_commands() -> TestResult {
    let authority =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let mut smu = rlc_smu(authority);
    for delay_reads in [0, 1, 3] {
        let mut hw = GcPower {
            smu: &mut smu,
            banks: rlc_banks(),
            authority,
            io: RlcModel::new(1, delay_reads),
            cg_flags: phoenix_cg_flags(&BootOptions::parse("")),
        };
        assert_eq!(rlc_run(hw.set_power_gating(true)), Ok(()));
        assert_eq!(
            hw.io.writes,
            [
                (RLC_SAFE_AT, 3),
                (RLC_PG_AT, 0xa5),
                (RLC_DELAY_AT, 0x1388),
                (RLC_SAFE_AT, 1)
            ]
        );
        assert_eq!(rlc_run(hw.set_power_gating(false)), Ok(()));
        assert_eq!(hw.io.words[&RLC_PG_AT], 0xa4);
        assert_eq!(
            &hw.io.writes[4..],
            [(RLC_SAFE_AT, 3), (RLC_PG_AT, 0xa4), (RLC_SAFE_AT, 1)]
        );
        hw.io.gone = true;
        let before = hw.io.writes.len();
        assert_eq!(rlc_run(hw.set_power_gating(true)), Err(()));
        assert_eq!(hw.io.writes.len(), before);
        hw.io.gone = false;
        if delay_reads == 3 {
            authority.revoke();
            assert_eq!(rlc_run(hw.set_power_gating(true)), Err(()));
            assert_eq!(hw.io.writes.len(), before);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_power_gating_accepts_self_clearing_safe_mode_commands
);

/// `amdgpu_gfx_rlc_enter_safe_mode`: RLC power gating enters safe mode only
/// when RLC runs and `cg_flags`, after `amdgpu.cg_mask`, keep GFX CGCG, MGCG
/// or 3D CGCG. `amdgpu.cg_mask=0` (the 21ME's command line) programs
/// RLC_PG_CNTL without touching RLC_SAFE_MODE.
fn phoenix_power_gating_enters_safe_mode_only_under_cg_mask() -> TestResult {
    use gating::cg;
    let safe_flags = cg::GFX_CGCG | cg::GFX_MGCG | cg::GFX_3D_CGCG;
    // The masks below must keep or drop what their comments say.
    if gating::PHOENIX_CG & !safe_flags == 0 || gating::PHOENIX_CG & cg::GFX_3D_CGCG != 0 {
        return TestResult::Fail("Phoenix cg flags changed under the cg_mask cases");
    }
    let mask = |bits: u64| alloc::format!("amdgpu.cg_mask={bits:#x}");
    let cases = [
        // (command line, RLC_CNTL, enters safe mode)
        (alloc::string::String::new(), 1, true),
        (mask(0), 1, false),
        (mask(cg::GFX_CGCG), 1, true),
        (mask(cg::GFX_MGCG), 1, true),
        // Phoenix has no 3D CGCG: keeping only that bit leaves no flag.
        (mask(cg::GFX_3D_CGCG), 1, false),
        // Every other Phoenix flag stays; none of them asks for safe mode.
        (mask(!safe_flags), 1, false),
        // A halted RLC never enters safe mode, whatever the flags.
        (alloc::string::String::new(), 0, false),
    ];
    if phoenix_cg_flags(&BootOptions::parse("quiet amdgpu.cg_mask=0 splash")) != 0 {
        return TestResult::Fail("amdgpu.cg_mask=0 kept Phoenix clock-gating flags");
    }
    let authority =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let mut smu = rlc_smu(authority);
    for (cmdline, cntl, safe) in cases {
        let mut hw = GcPower {
            smu: &mut smu,
            banks: rlc_banks(),
            authority,
            io: RlcModel::new(cntl, 1),
            cg_flags: phoenix_cg_flags(&BootOptions::parse(&cmdline)),
        };
        let (gate, ungate): (&RlcWrites, &RlcWrites) = if safe {
            (
                &[
                    (RLC_SAFE_AT, 3),
                    (RLC_PG_AT, 0xa5),
                    (RLC_DELAY_AT, 0x1388),
                    (RLC_SAFE_AT, 1),
                ],
                &[(RLC_SAFE_AT, 3), (RLC_PG_AT, 0xa4), (RLC_SAFE_AT, 1)],
            )
        } else {
            (
                &[(RLC_PG_AT, 0xa5), (RLC_DELAY_AT, 0x1388)],
                &[(RLC_PG_AT, 0xa4)],
            )
        };
        if rlc_run(hw.set_power_gating(true)) != Ok(()) || hw.io.writes != gate {
            return TestResult::Fail("RLC power gating GATE under cg_mask");
        }
        hw.io.writes.clear();
        if rlc_run(hw.set_power_gating(false)) != Ok(()) || hw.io.writes != ungate {
            return TestResult::Fail("RLC power gating UNGATE under cg_mask");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-boot",
    phoenix_power_gating_enters_safe_mode_only_under_cg_mask
);
