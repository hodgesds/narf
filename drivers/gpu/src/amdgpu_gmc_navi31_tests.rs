// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixtures for the Navi31/32/33 GMC v11 owner, mirroring
//! `amdgpu_gmc_navi48_tests.rs`.

use super::*;
/// The owner's backing with a GART of the default size.
const BYTES: u64 = TABLE + GART_SIZE / 512;
use crate::amdgpu::__test_chip_info_for_pci_id;
use crate::amdgpu_gfx_navi22::tests::gpu as base_gpu;
use crate::amdgpu_vmhub_regs::{
    GFXHUB_V11_5_0, GFXHUB_V3_0, GFXHUB_V3_0_3, MMHUB_V3_0, MMHUB_V3_0_2,
};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::future::Future;
use narf_bus::BusDeviceCap;
use narf_capabilities::Cap;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PhysAddr;

#[derive(Debug)]
struct Fake {
    registers: BTreeMap<u64, u32>,
    writes: Vec<(u64, u32)>,
    reads: Vec<u64>,
    memory: Vec<u32>,
    stall: Option<u64>,
    revoke_on: Option<(u64, Cap<BusDeviceCap, Write>)>,
}
impl Fake {
    fn new() -> Self {
        Self {
            registers: BTreeMap::new(),
            writes: Vec::new(),
            reads: Vec::new(),
            memory: alloc::vec![0; (BYTES / 4) as usize],
            stall: None,
            revoke_on: None,
        }
    }
    fn base_regs(&mut self, base: u64, r: HubRegs) {
        self.registers
            .insert(base + u64::from(r.fb_base) * 4, 0x800);
        self.registers.insert(base + u64::from(r.fb_top) * 4, 0xbff);
        self.registers
            .insert(base + u64::from(r.fb_offset) * 4, 0x100);
        // VMID0's ACK is live from the start.
        self.registers.insert(base + u64::from(r.inv_ack) * 4, 1);
        // The MMHUB semaphore is free (a read returning 1).
        self.registers.insert(base + u64::from(r.inv_sem) * 4, 1);
    }
}
impl Io for Fake {
    fn read(&mut self, address: u64) -> u32 {
        self.reads.push(address);
        if Some(address) == self.stall {
            return 0;
        }
        *self.registers.get(&address).unwrap_or(&0)
    }
    fn write(&mut self, address: u64, value: u32) {
        self.writes.push((address, value));
        self.registers.insert(address, value);
        // A released MMHUB semaphore reads 1 (acquired) on the next sample.
        // Both MMHUB tables' semaphore registers: the 3.0.0/3.0.1 one
        // (0x0762) and the 3.0.2 one (0x06e2).
        if (address == 0x20000 + u64::from(MM.inv_sem) * 4
            || address == 0x20000 + u64::from(MM_3_0_2.inv_sem) * 4)
            && value == 0
        {
            self.registers.insert(address, 1);
        }
        if let Some((when, cap)) = self.revoke_on {
            if address == when {
                cap.revoke();
            }
        }
    }
    fn memory64(&mut self, map: MmioRegion, offset: u64, value: u64) {
        let base = map.phys.raw() - 0x9000_0000;
        let index = ((base + offset) / 4) as usize;
        self.memory[index] = value as u32;
        self.memory[index + 1] = (value >> 32) as u32;
    }
}

fn pool() -> Pool {
    let map = MmioRegion {
        phys: PhysAddr::new(0x9000_0000),
        virt: 0x4000,
        len: BYTES,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: Fake owns all memory accesses; mapping is never dereferenced.
    unsafe { Pool::from_owned_range(map, 0x8_0000_4000) }.unwrap()
}
fn layout_for_mm(die: Gfx11Die, mm: HubRegs, mm_vmhub: VmHubRegs) -> Layout {
    let (gfx, gfx_vmhub) = match die {
        Gfx11Die::Navi32 => (GFX_11_0_3, GFXHUB_V3_0_3),
        Gfx11Die::Strix => (GFX_11_5_0, GFXHUB_V11_5_0),
        _ => (GFX, GFXHUB_V3_0),
    };
    Layout {
        die,
        bases: [0x10000, 0x20000],
        hubs: [gfx, mm],
        vmhub: [gfx_vmhub, mm_vmhub],
        nbio: 0x30000,
        osssys: 0x40000,
    }
}
fn fixture_for(die: Gfx11Die) -> (Pool, Engine<Fake>) {
    fixture_for_mm(die, MM, MMHUB_V3_0)
}
fn fixture_for_mm(die: Gfx11Die, mm: HubRegs, mm_vmhub: VmHubRegs) -> (Pool, Engine<Fake>) {
    let pool = pool();
    let mut io = Fake::new();
    let layout = layout_for_mm(die, mm, mm_vmhub);
    io.registers.insert(0x30000 + 0x12d * 4, 0x7f000);
    io.base_regs(0x10000, layout.hubs[0]);
    io.base_regs(0x20000, layout.hubs[1]);
    let engine = Engine {
        io,
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        layout,
        memory: pool.reserve(BYTES).unwrap(),
        vram_size: 16 << 30,
        gart_size: GART_SIZE,
        state: State::Prepared,
        aperture: None,
        geometry: None,
        fault_irqs: false,
        mmhub_suspended: false,
    };
    (pool, engine)
}
fn fixture() -> (Pool, Engine<Fake>) {
    fixture_for(Gfx11Die::Navi31)
}
fn run<T>(future: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}

/// The corrected die↔GC pairing (lane 1), now including Phoenix's
/// GC 11.0.1 and Strix Point's GC 11.5.0 as first-class dies of this owner.
fn gmc_navi31_die_identity() -> TestResult {
    if Gfx11Die::from_gc((11, 0, 0)) != Some(Gfx11Die::Navi31)
        || Gfx11Die::from_gc((11, 0, 3)) != Some(Gfx11Die::Navi32)
        || Gfx11Die::from_gc((11, 0, 2)) != Some(Gfx11Die::Navi33)
        || Gfx11Die::from_gc((11, 0, 1)) != Some(Gfx11Die::Phoenix)
        || Gfx11Die::from_gc((11, 5, 0)) != Some(Gfx11Die::Strix)
        || Gfx11Die::from_gc((11, 5, 1)).is_some()
    {
        return TestResult::Fail("die from GC version");
    }
    if Gfx11Die::Navi31.gc_version() != (11, 0, 0)
        || Gfx11Die::Navi32.gc_version() != (11, 0, 3)
        || Gfx11Die::Navi33.gc_version() != (11, 0, 2)
        || Gfx11Die::Phoenix.gc_version() != (11, 0, 1)
        || Gfx11Die::Strix.gc_version() != (11, 5, 0)
    {
        return TestResult::Fail("GC version round trip");
    }
    let blocks = [
        ip::IpBlock {
            hw_id: ip::HW_ID_GC,
            instance: 0,
            major: 11,
            minor: 0,
            revision: 0,
            sub_revision: 0,
            variant: 0,
            num_bases: 1,
            base_addrs: [0x4000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        },
        ip::IpBlock {
            hw_id: ip::HW_ID_GC,
            instance: 0,
            major: 11,
            minor: 0,
            revision: 0,
            sub_revision: 0,
            variant: 0,
            num_bases: 1,
            base_addrs: [0x4000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        },
    ];
    if Gfx11Die::from_ip_blocks(&blocks).is_some() {
        return TestResult::Fail("duplicate GC block accepted");
    }
    if GART_SIZE != 512 << 20 || BYTES - TABLE != 131072 * 8 {
        return TestResult::Fail("GART size");
    }
    if FIRST_KFD_VMID != 8
        || is_gfx_vmid(0)
        || !is_gfx_vmid(1)
        || !is_gfx_vmid(7)
        || is_gfx_vmid(8)
        || is_kfd_vmid(7)
        || !is_kfd_vmid(8)
        || !is_kfd_vmid(15)
        || is_kfd_vmid(16)
    {
        return TestResult::Fail("VMID split");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/gmc-navi31", gmc_navi31_die_identity);

/// The Navi32 GFXHUB table in `amdgpu_vmhub_regs` matches
/// `gc_11_0_3_offset.h`: the +0x10 GCMC/GCVM shift and the +0x4 L2
/// shift, against the 11.0.0 table it replaces.
fn gmc_navi31_navi32_hub_table_matches_linux() -> TestResult {
    if GFXHUB_V3_0_3.ctx0_pt_base_lo != 0x1703
        || GFXHUB_V3_0_3.ctx0_pt_start_lo != 0x1723
        || GFXHUB_V3_0_3.ctx0_pt_end_lo != 0x1743
        || GFXHUB_V3_0_3.ctx0_cntl != 0x1698
        || GFXHUB_V3_0_3.inv_eng0_req != 0x16bb
        || GFXHUB_V3_0_3.inv_eng0_ack != 0x16cd
        || GFXHUB_V3_0_3.inv_eng0_sem != 0x16a9
        || GFXHUB_V3_0_3.eng_distance != 1
        || GFXHUB_V3_0_3.semaphore
        || GFXHUB_V3_0.ctx0_pt_base_lo != 0x16f3
        || GFXHUB_V3_0.ctx0_pt_base_lo != GFX.pt_base
    {
        return TestResult::Fail("GFXHUB_V3_0_3");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_navi31_navi32_hub_table_matches_linux
);

fn descriptor(mut f: impl FnMut(&mut AmdGpu)) -> AmdGpu {
    let mut gpu = base_gpu();
    gpu.chip = __test_chip_info_for_pci_id(0x1002, 0x744C).unwrap();
    // bank() bounds every bank against this: the NBIF bank needs
    // 0x304b8 bytes (base 0xc000 dwords + the 0x12d remap dword), and
    // Layout::resolve requires the HDP remap hole at 0x7f000, so the
    // BAR must cover 0x7f004. Same length as the shared gpu() helper.
    gpu.regs.len = 0x80000;
    gpu.vram.size = 16 << 30;
    gpu.ip_blocks = alloc::vec![
        ip::IpBlock {
            hw_id: ip::HW_ID_GC,
            instance: 0,
            major: 11,
            minor: 0,
            revision: 0,
            sub_revision: 0,
            variant: 0,
            num_bases: 1,
            base_addrs: [0x4000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        },
        ip::IpBlock {
            hw_id: ip::HW_ID_MMHUB,
            instance: 0,
            major: 3,
            minor: 0,
            revision: 0,
            sub_revision: 0,
            variant: 0,
            num_bases: 1,
            base_addrs: [0x8000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        },
        ip::IpBlock {
            hw_id: ip::HW_ID_NBIF,
            instance: 0,
            major: 7,
            minor: 7,
            revision: 0,
            sub_revision: 0,
            variant: 0,
            num_bases: 3,
            base_addrs: [0, 0, 0xc000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        },
        ip::IpBlock {
            hw_id: ip::HW_ID_OSSSYS,
            instance: 0,
            major: 6,
            minor: 0,
            revision: 0,
            sub_revision: 0,
            variant: 0,
            num_bases: 1,
            base_addrs: [0x9000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        },
    ];
    f(&mut gpu);
    gpu
}
fn gmc_new(gpu: &AmdGpu, cap: Cap<BusDeviceCap, Write>, pool: &Pool) -> Result<Gmc, Error> {
    // SAFETY: owned register fixture; all unsupported paths reject
    // before any allocation, and the happy path reserves only.
    unsafe { Gmc::new(gpu, cap, pool) }
}

/// Every identity, bank and pool precondition is checked before any
/// allocation, on the exact bank tables the device would get.
#[allow(clippy::type_complexity)]
fn gmc_navi31_constructor_checks_exact_banks_and_pool_before_allocation() -> TestResult {
    let pool = pool();
    let cap =
        || Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let cases: [(&str, fn(&mut AmdGpu)); 12] = [
        ("wrong device", |g| {
            g.chip = __test_chip_info_for_pci_id(0x1002, 0x73ff).unwrap()
        }),
        ("non-AMD vendor", |g| g.chip.vid = 0x8086),
        ("short BAR", |g| g.regs.len = 0x20000),
        ("GC revision", |g| g.ip_blocks[0].revision = 1),
        ("Phoenix GC", |g| {
            g.ip_blocks[0].minor = 0;
            g.ip_blocks[0].revision = 1;
        }),
        ("GC minor", |g| g.ip_blocks[0].minor = 1),
        ("GC duplicate", |g| {
            g.ip_blocks.push(g.ip_blocks[0]);
        }),
        ("MMHUB minor", |g| g.ip_blocks[1].minor = 1),
        ("MMHUB revision", |g| g.ip_blocks[1].revision = 2),
        ("NBIF bases", |g| g.ip_blocks[2].num_bases = 2),
        ("GC base too high", |g| {
            // The GC bank ends at base + (0x1752 + 1) dwords; 0x1f000
            // puts that end past the 0x80000 BAR.
            g.ip_blocks[0].base_addrs[0] = 0x1f000;
        }),
        ("OSSSYS version", |g| g.ip_blocks[3].major = 7),
    ];
    for (name, mutate) in cases {
        let gpu = descriptor(mutate);
        if gmc_new(&gpu, cap(), &pool).is_ok() || pool.available() != BYTES {
            return TestResult::Fail(name);
        }
    }
    // Phoenix's GC 11.0.1 is refused even on the Navi31 device id.
    let gpu = descriptor(|g| g.ip_blocks[0].revision = 1);
    if gmc_new(&gpu, cap(), &pool).is_ok() {
        return TestResult::Fail("Phoenix GC 11.0.1");
    }
    let gpu = descriptor(|_| {});
    let cap = cap();
    let gmc = match gmc_new(&gpu, cap, &pool) {
        Ok(gmc) => gmc,
        Err(_) => return TestResult::Fail("happy path"),
    };
    if gmc.die() != Gfx11Die::Navi31
        || gmc.state() != State::Prepared
        || gmc.aperture().is_some()
        || gmc.framebuffer().is_some()
    {
        return TestResult::Fail("prepared state");
    }
    drop(gmc);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_navi31_constructor_checks_exact_banks_and_pool_before_allocation
);

/// One GMC rejection case: a name and the mutation that must fail `gmc_new`.
type GmcCase<'a> = (&'a str, fn(&mut AmdGpu));

/// Phoenix takes the same owner with MMHUB 3.0.1 on BASE_IDX 1: the GC
/// bank is 11.0.1, the MMHUB bank is (3,0,1) at window 1, and the GFX
/// table is the 11.0.0 one. Strix, a discrete GC version on a Phoenix
/// DID, and a 3.0.0 MMHUB on Phoenix are all refused.
fn gmc_navi31_phoenix_resolves_mmhub_3_0_1_on_window_1() -> TestResult {
    let pool = pool();
    let cap =
        || Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let phoenix = |f: fn(&mut AmdGpu)| {
        let mut gpu = descriptor(|_| {});
        gpu.chip = __test_chip_info_for_pci_id(0x1002, 0x15BF).unwrap();
        (
            gpu.ip_blocks[0].major,
            gpu.ip_blocks[0].minor,
            gpu.ip_blocks[0].revision,
        ) = (11, 0, 1);
        (
            gpu.ip_blocks[1].major,
            gpu.ip_blocks[1].minor,
            gpu.ip_blocks[1].revision,
        ) = (3, 0, 1);
        gpu.ip_blocks[1].num_bases = 2;
        gpu.ip_blocks[1].base_addrs[1] = 0x8000;
        f(&mut gpu);
        gpu
    };
    let gpu = phoenix(|_| {});
    let gmc = match gmc_new(&gpu, cap(), &pool) {
        Ok(gmc) => gmc,
        Err(_) => return TestResult::Fail("Phoenix happy path"),
    };
    if gmc.die() != Gfx11Die::Phoenix || gmc.state() != State::Prepared {
        return TestResult::Fail("Phoenix die or state");
    }
    drop(gmc);
    let gpu = phoenix(|g| {
        let oss = g
            .ip_blocks
            .iter_mut()
            .find(|b| b.hw_id == ip::HW_ID_OSSSYS)
            .unwrap();
        oss.revision = 1;
    });
    let gmc = gmc_new(&gpu, cap(), &pool).expect("HawkPoint OSSSYS 6.0.1");
    assert_eq!(gmc.die(), Gfx11Die::Phoenix);
    drop(gmc);
    let cases: [GmcCase<'_>; 4] = [
        ("Strix DID", |g| {
            g.chip = __test_chip_info_for_pci_id(0x1002, 0x150E).unwrap();
        }),
        ("discrete GC on Phoenix DID", |g| {
            g.ip_blocks[0].revision = 0;
        }),
        ("MMHUB 3.0.0 on Phoenix", |g| {
            g.ip_blocks[1].revision = 0;
        }),
        ("MMHUB window 0 on Phoenix", |g| {
            g.ip_blocks[1].num_bases = 1;
        }),
    ];
    for (name, mutate) in cases {
        let gpu = phoenix(mutate);
        if gmc_new(&gpu, cap(), &pool).is_ok() || pool.available() != BYTES {
            return TestResult::Fail(name);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_navi31_phoenix_resolves_mmhub_3_0_1_on_window_1
);

/// Strix Point takes the same owner with GC 11.5.0 and either MMHUB
/// 3.0.1 on BASE_IDX 1 or MMHUB 3.0.2 on BASE_IDX 0: the resolved table
/// travels with the layout, so a 3.0.2 part programs the 0x80-lower block.
/// A Phoenix DID reporting GC 11.5.0, a Strix DID reporting GC 11.0.1, a
/// 3.0.0 MMHUB on Strix, and a 3.0.1 MMHUB on window 0 are all refused.
fn gmc_navi31_strix_resolves_mmhub_3_0_1_or_3_0_2() -> TestResult {
    let pool = pool();
    let cap =
        || Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let strix = |f: fn(&mut AmdGpu)| {
        let mut gpu = descriptor(|_| {});
        gpu.chip = __test_chip_info_for_pci_id(0x1002, 0x150E).unwrap();
        (
            gpu.ip_blocks[0].major,
            gpu.ip_blocks[0].minor,
            gpu.ip_blocks[0].revision,
        ) = (11, 5, 0);
        (
            gpu.ip_blocks[1].major,
            gpu.ip_blocks[1].minor,
            gpu.ip_blocks[1].revision,
        ) = (3, 0, 1);
        gpu.ip_blocks[1].num_bases = 2;
        gpu.ip_blocks[1].base_addrs[1] = 0x8000;
        f(&mut gpu);
        gpu
    };
    let gpu = strix(|_| {});
    let gmc = match gmc_new(&gpu, cap(), &pool) {
        Ok(gmc) => gmc,
        Err(_) => return TestResult::Fail("Strix 3.0.1 happy path"),
    };
    if gmc.die() != Gfx11Die::Strix || gmc.state() != State::Prepared {
        return TestResult::Fail("Strix 3.0.1 die or state");
    }
    drop(gmc);
    let gpu = strix(|g| {
        g.ip_blocks[1].revision = 2;
        g.ip_blocks[1].num_bases = 1;
    });
    let gmc = match gmc_new(&gpu, cap(), &pool) {
        Ok(gmc) => gmc,
        Err(_) => return TestResult::Fail("Strix 3.0.2 happy path"),
    };
    if gmc.die() != Gfx11Die::Strix || gmc.state() != State::Prepared {
        return TestResult::Fail("Strix 3.0.2 die or state");
    }
    drop(gmc);
    let cases: [GmcCase<'_>; 4] = [
        ("Phoenix DID with GC 11.5.0", |g| {
            g.chip = __test_chip_info_for_pci_id(0x1002, 0x15BF).unwrap();
        }),
        ("Strix DID with GC 11.0.1", |g| {
            (
                g.ip_blocks[0].major,
                g.ip_blocks[0].minor,
                g.ip_blocks[0].revision,
            ) = (11, 0, 1);
        }),
        ("MMHUB 3.0.0 on Strix", |g| {
            g.ip_blocks[1].revision = 0;
        }),
        ("MMHUB 3.0.1 on window 0", |g| {
            g.ip_blocks[1].num_bases = 1;
        }),
    ];
    for (name, mutate) in cases {
        let gpu = strix(mutate);
        if gmc_new(&gpu, cap(), &pool).is_ok() || pool.available() != BYTES {
            return TestResult::Fail(name);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_navi31_strix_resolves_mmhub_3_0_1_or_3_0_2
);

/// VMID0 bring-up on both Strix hubs — the GC 11.5.0 table and the MMHUB
/// 3.0.2 table — with the same GFX11 literals as Navi31 (the field values
/// agree across `gc_11_5_0_sh_mask.h` / `mmhub_3_0_2_sh_mask.h`), one TLB
/// invalidation of VMID0 per hub on engine 17, the MMHUB semaphore held
/// around its flush, then the MMHUB private-cache invalidation bit. The
/// 3.0.1 arm reuses the existing `MM` table and is covered by the resolve
/// test above.
fn gmc_navi31_strix_initialize_programs_both_hubs_and_flushes_tlb() -> TestResult {
    let (_pool, mut engine) = fixture_for_mm(Gfx11Die::Strix, MM_3_0_2, MMHUB_V3_0_2);
    let aperture = match run(engine.initialize()) {
        Ok(aperture) => aperture,
        Err(_) => return TestResult::Fail("initialize"),
    };
    if engine.state != State::Ready || !engine.state.vmid0_ready() {
        return TestResult::Fail("ready state");
    }
    // The GART starts on a 4 GiB boundary past the 16 GiB VRAM.
    if aperture.start != 0xc_0000_0000 || aperture.size != GART_SIZE {
        return TestResult::Fail("aperture placement");
    }
    let reg = |base: u64, r: u32| engine.io.registers.get(&(base + u64::from(r) * 4)).copied();
    for (base, r) in [(0x10000, GFX_11_5_0), (0x20000, MM_3_0_2)] {
        // L1: ENABLE_L1_TLB | SYSTEM_ACCESS_MODE=3 | ADM | MTYPE=UC(3).
        if reg(base, r.l1) != Some(0x1859) {
            return TestResult::Fail("L1 TLB control");
        }
        // L2: ENABLE_L2_CACHE | CONTEXT1_IDENTITY_ACCESS_MODE=1, the
        // default page staying in VRAM (OUT_TO_SYSTEM_MEMORY clear).
        if reg(base, r.l2) != Some(0x80001) {
            return TestResult::Fail("L2 cache control");
        }
        if reg(base, r.l2_3) != Some(0x80130009) {
            return TestResult::Fail("L2 CNTL3");
        }
        if reg(base, r.l2_4) != Some(0x01) || reg(base, r.l2_5) != Some(0x3fe0) {
            return TestResult::Fail("L2 CNTL4/5");
        }
        // All eleven fault-enable defaults, status-address bits clear.
        if reg(base, r.fault_cntl) != Some(0x1ffc) {
            return TestResult::Fail("fault control");
        }
        if reg(base, r.fault_cntl2) != Some(0x40000) {
            return TestResult::Fail("fault CNTL2");
        }
        // VMID0: ENABLE + the seven fault-enable defaults, flat PT.
        if reg(base, r.ctx) != Some(0x555401) {
            return TestResult::Fail("VMID0 context");
        }
        // The invalidation ranges cover the 48-bit space.
        for index in 0..18u64 {
            let lo = reg(base, r.inv_range + (index * 2) as u32);
            let hi = reg(base, r.inv_range + (index * 2) as u32 + 1);
            if lo != Some(0xffffffff) || hi != Some(0x1f) {
                return TestResult::Fail("invalidation range");
            }
        }
        // The kernel engine's invalidation of VMID0.
        if !engine
            .io
            .writes
            .contains(&(base + u64::from(r.inv_req) * 4, 0xf80001))
        {
            return TestResult::Fail("TLB invalidation request");
        }
    }
    // MMHUB-only: the semaphore was released, then the private-cache
    // invalidation bit was set in the bank-select register.
    if !engine
        .io
        .writes
        .contains(&(0x20000 + u64::from(MM_3_0_2.inv_sem) * 4, 0))
        || reg(0x20000, MM_3_0_2.l2_bank_select) != Some(1 << 25)
    {
        return TestResult::Fail("MMHUB private-cache invalidation");
    }
    // The GFX hub's semaphore was never touched.
    if engine
        .io
        .writes
        .iter()
        .any(|(a, _)| *a == 0x10000 + u64::from(GFX_11_5_0.inv_sem) * 4)
    {
        return TestResult::Fail("GFX semaphore touched");
    }
    // The FB agreement check read the MM hub's own registers: a 3.0.2
    // part's FB base lives at 0x086c, and the stale 0x08ec read would
    // have failed `initialize` with `Invalid`.
    if reg(0x20000, MM_3_0_2.fb_base) != Some(0x800)
        || reg(0x20000, MM_3_0_2.fb_offset) != Some(0x100)
    {
        return TestResult::Fail("MMHUB 3.0.2 FB registers");
    }
    if run(engine.initialize()) != Err(Error::Busy) {
        return TestResult::Fail("second initialize not refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_navi31_strix_initialize_programs_both_hubs_and_flushes_tlb
);

/// VMID0 bring-up on both hubs, with the GFX11 literals from
/// `gc_11_0_0_sh_mask.h` / `mmhub_3_0_0_sh_mask.h`, and one TLB
/// invalidation of VMID0 per hub on engine 17 — GFX then MM, the
/// MMHUB semaphore held around its flush, then the MMHUB private-cache
/// invalidation bit.
fn gmc_navi31_initialize_programs_both_hubs_and_flushes_tlb() -> TestResult {
    let (_pool, mut engine) = fixture();
    let aperture = match run(engine.initialize()) {
        Ok(aperture) => aperture,
        Err(_) => return TestResult::Fail("initialize"),
    };
    if engine.state != State::Ready || !engine.state.vmid0_ready() {
        return TestResult::Fail("ready state");
    }
    // The GART starts on a 4 GiB boundary past the 16 GiB VRAM.
    if aperture.start != 0xc_0000_0000 || aperture.size != GART_SIZE {
        return TestResult::Fail("aperture placement");
    }
    let reg = |base: u64, r: u32| engine.io.registers.get(&(base + u64::from(r) * 4)).copied();
    for (base, r) in [(0x10000, GFX), (0x20000, MM)] {
        // L1: ENABLE_L1_TLB | SYSTEM_ACCESS_MODE=3 | ADM | MTYPE=UC(3).
        if reg(base, r.l1) != Some(0x1859) {
            return TestResult::Fail("L1 TLB control");
        }
        // L2: ENABLE_L2_CACHE | CONTEXT1_IDENTITY_ACCESS_MODE=1, the
        // default page staying in VRAM (OUT_TO_SYSTEM_MEMORY clear).
        if reg(base, r.l2) != Some(0x80001) {
            return TestResult::Fail("L2 cache control");
        }
        if reg(base, r.l2_3) != Some(0x80130009) {
            return TestResult::Fail("L2 CNTL3");
        }
        if reg(base, r.l2_4) != Some(0x01) || reg(base, r.l2_5) != Some(0x3fe0) {
            return TestResult::Fail("L2 CNTL4/5");
        }
        // All eleven fault-enable defaults, status-address bits clear.
        if reg(base, r.fault_cntl) != Some(0x1ffc) {
            return TestResult::Fail("fault control");
        }
        if reg(base, r.fault_cntl2) != Some(0x40000) {
            return TestResult::Fail("fault CNTL2");
        }
        // VMID0: ENABLE + the seven fault-enable defaults, flat PT.
        if reg(base, r.ctx) != Some(0x555401) {
            return TestResult::Fail("VMID0 context");
        }
        // The invalidation ranges cover the 48-bit space.
        for index in 0..18u64 {
            let lo = reg(base, r.inv_range + (index * 2) as u32);
            let hi = reg(base, r.inv_range + (index * 2) as u32 + 1);
            if lo != Some(0xffffffff) || hi != Some(0x1f) {
                return TestResult::Fail("invalidation range");
            }
        }
        // The kernel engine's invalidation of VMID0.
        if !engine
            .io
            .writes
            .contains(&(base + u64::from(r.inv_req) * 4, 0xf80001))
        {
            return TestResult::Fail("TLB invalidation request");
        }
    }
    // MMHUB-only: the semaphore was released, then the private-cache
    // invalidation bit was set in the bank-select register.
    if !engine
        .io
        .writes
        .contains(&(0x20000 + u64::from(MM.inv_sem) * 4, 0))
        || reg(0x20000, MM.l2_bank_select) != Some(1 << 25)
    {
        return TestResult::Fail("MMHUB private-cache invalidation");
    }
    // The GFX hub's semaphore was never touched.
    if engine
        .io
        .writes
        .iter()
        .any(|(a, _)| *a == 0x10000 + u64::from(GFX.inv_sem) * 4)
    {
        return TestResult::Fail("GFX semaphore touched");
    }
    // The test pages: PTE 0x61 (V/R/W, NC VRAM) for the source and
    // destination pages, at the physical addresses the FB geometry gives.
    let phys = |addr: u64| addr - 0x800000000 + 0x100000000;
    for (index, offset) in [8192u64, 12288].into_iter().enumerate() {
        let pte = phys(0x8_0000_4000 + offset) | 0x61;
        let entry = TABLE as usize / 4 + index * 2;
        let lo = engine.io.memory[entry];
        let hi = engine.io.memory[entry + 1];
        if u64::from(hi) << 32 | u64::from(lo) != pte {
            return TestResult::Fail("test PTEs");
        }
    }
    if run(engine.initialize()) != Err(Error::Busy) {
        return TestResult::Fail("initialize replayed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_navi31_initialize_programs_both_hubs_and_flushes_tlb
);

/// Navi32's GFX hub programs through the shifted 11.0.3 table; the
/// MMHUB table is shared with Navi31/33.
fn gmc_navi31_navi32_programs_shifted_registers() -> TestResult {
    let (_pool, mut engine) = fixture_for(Gfx11Die::Navi32);
    if run(engine.initialize()).is_err() {
        return TestResult::Fail("Navi32 initialize");
    }
    let reg = |base: u64, r: u32| engine.io.registers.get(&(base + u64::from(r) * 4)).copied();
    if reg(0x10000, GFX_11_0_3.l1) != Some(0x1859)
        || reg(0x10000, GFX_11_0_3.ctx) != Some(0x555401)
        || reg(0x10000, GFX_11_0_3.inv_req) != Some(0xf80001)
        || reg(0x20000, MM.ctx) != Some(0x555401)
    {
        return TestResult::Fail("Navi32 hub registers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_navi31_navi32_programs_shifted_registers
);

/// `gfxhub_v3_0_setup_vmid_config` / `mmhub_v3_0_setup_vmid_config` for
/// VMIDs 1..15: each enabled with depth 3 and block size 9, every fault
/// default and no retry, bounded to the 48-bit space, based at an owned
/// root whose every entry is GMC 11's invalid pattern. One invalidation
/// of all fifteen per hub on engine 17, the MMHUB semaphore held.
fn gmc_navi31_client_contexts_start_at_an_empty_root() -> TestResult {
    let (_pool, mut engine) = fixture();
    if run(engine.prepare_clients()) != Err(Error::Busy) {
        return TestResult::Fail("client contexts before VMID0");
    }
    run(engine.initialize()).unwrap();
    let ack = |hub: u64, reg: u64| hub + reg * 4;
    for (hub, a, s) in [(0x10000, 0x16ce, 0x16aa), (0x20000, 0x786, 0x762)] {
        engine.io.registers.insert(ack(hub, a), 0xffff);
        engine.io.registers.insert(ack(hub, s), 1);
    }
    let writes = engine.io.writes.len();
    if let Err(e) = run(engine.prepare_clients()) {
        let _ = e;
        return TestResult::Fail("client contexts");
    }
    if engine.state != State::ClientsReady || !engine.state.vmid0_ready() {
        return TestResult::Fail("clients ready state");
    }
    // The empty root: 512 entries of PDE_PTE (bit 54 on GMC 11 —
    // `AMDGPU_PDE_PTE`, `amdgpu_vm.h`; bit 63 is the GFX12 pattern),
    // none VALID.
    let root = EMPTY_ROOT as usize / 4;
    if (0..512).any(|i| engine.io.memory[root + 2 * i..root + 2 * i + 2] != [0, 0x0040_0000]) {
        return TestResult::Fail("empty root pattern");
    }
    // depth 3 at 2:1, block size 9 encodes as 0 (the field holds
    // block_size - 9), no retry (bit 8 clear — faults raise instead),
    // the seven fault defaults at 10..22.
    let cntl = 1 | 3 << 1 | 0x555400;
    for (hub, base, start, end, ctx, req, sem) in [
        (0x10000u64, 0x16f3, 0x1713, 0x1733, 0x1688, 0x16bc, 0x16aa),
        (0x20000, 0x7ab, 0x7cb, 0x7eb, 0x740, 0x774, 0x762),
    ] {
        let reg = |r: u64| engine.io.registers.get(&(hub + r * 4)).copied();
        for vmid in 1..16u64 {
            // The fixture's VRAM physical addresses carry a high word of 1
            // (VMID0's root is 0x1_0000_8001).
            if reg(base + 2 * vmid) != Some(0x5001)
                || reg(base + 2 * vmid + 1) != Some(1)
                || reg(start + 2 * vmid) != Some(0)
                || reg(end + 2 * vmid) != Some(u32::MAX)
                || reg(end + 2 * vmid + 1) != Some(0xf)
                || reg(ctx + vmid) != Some(cntl)
            {
                return TestResult::Fail("client context registers");
            }
        }
        // VMID0's context is untouched.
        if engine.io.writes[writes..]
            .iter()
            .any(|(a, _)| *a == hub + ctx * 4 || *a == hub + base * 4)
        {
            return TestResult::Fail("VMID0 reprogrammed");
        }
        if !engine.io.writes[writes..].contains(&(hub + req * 4, 0x00f8_fffe)) {
            return TestResult::Fail("one invalidation of every client VMID");
        }
        let released = engine.io.writes[writes..].contains(&(hub + sem * 4, 0));
        if released != (hub == 0x20000) {
            return TestResult::Fail("semaphore only on MMHUB");
        }
    }
    if run(engine.prepare_clients()) != Err(Error::Busy) {
        return TestResult::Fail("client contexts replayed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_navi31_client_contexts_start_at_an_empty_root
);

/// The PASID LUTs: both hubs' slots written, read back from the GFX
/// LUT, 0 unmapping, and a PASID flush touching only its VMIDs.
fn gmc_navi31_pasid_mapping_round_trip() -> TestResult {
    let (_pool, mut engine) = fixture();
    run(engine.initialize()).unwrap();
    if engine.map_pasid(16, 1) != Err(Error::Invalid)
        || engine.pasid_for_vmid(16) != Err(Error::Invalid)
    {
        return TestResult::Fail("VMID bounds");
    }
    if engine.pasid_for_vmid(3) != Ok(None) {
        return TestResult::Fail("unmapped PASID");
    }
    engine.map_pasid(3, 0x1234).unwrap();
    engine.map_pasid(7, 0x1234).unwrap();
    if engine.pasid_for_vmid(3) != Ok(Some(0x1234))
        || engine.pasid_for_vmid(7) != Ok(Some(0x1234))
        || engine
            .io
            .registers
            .get(&(0x40000 + 0x10 * 4 + 3 * 4))
            .copied()
            != Some(0x1234)
    {
        return TestResult::Fail("PASID written to both LUTs");
    }
    // Only VMIDs 3 and 7 are flushed, on both hubs.
    let ack = |hub: u64, reg: u64| hub + reg * 4;
    for (hub, a) in [(0x10000, 0x16ce), (0x20000, 0x786)] {
        engine.io.registers.insert(ack(hub, a), 0xffff);
    }
    let writes = engine.io.writes.len();
    if run(engine.flush_tlb_pasid(0x1234)).is_err() {
        return TestResult::Fail("PASID flush");
    }
    for (base, req) in [(0x10000u64, 0x16bc_u32), (0x20000, 0x774_u32)] {
        for vmid in [3u32, 7] {
            // The request word is (1 << vmid) | 0xF80000.
            if !engine.io.writes[writes..]
                .contains(&(base + u64::from(req) * 4, (1 << vmid) | 0xf80000))
            {
                return TestResult::Fail("PASID flush request");
            }
        }
        // No other VMID was flushed.
        if engine.io.writes[writes..]
            .iter()
            .filter(|(a, _)| *a == base + u64::from(req) * 4)
            .count()
            != 2
        {
            return TestResult::Fail("PASID flush scope");
        }
    }
    if run(engine.flush_tlb_pasid(0x9999)).is_err() {
        return TestResult::Fail("unknown PASID flush");
    }
    engine.map_pasid(3, 0).unwrap();
    if engine.pasid_for_vmid(3) != Ok(None) {
        return TestResult::Fail("PASID unmap");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_navi31_pasid_mapping_round_trip
);

/// A TLB invalidation whose ACK never comes fails closed and quarantines
/// the owner; a revoked authority does the same, retaining the published
/// backing pages instead of freeing translations the GPU may still hold.
fn gmc_navi31_cancel_timeout_and_revoke_retain_translation_memory() -> TestResult {
    let (pool, mut engine) = fixture();
    engine.io.stall = Some(0x10000 + 0x16ce * 4);
    if run(engine.initialize()) != Err(Error::Timeout) {
        return TestResult::Fail("stalled ACK times out");
    }
    if engine.state != State::Failed {
        return TestResult::Fail("timeout quarantines");
    }
    drop(engine);
    if pool.available() != 0 {
        return TestResult::Fail("timed-out PT backing reused");
    }
    let (pool, mut engine) = fixture();
    engine.io.revoke_on = Some((0x7f000, engine.authority));
    if run(engine.initialize()) != Err(Error::Revoked) || engine.io.writes.len() != 1 {
        return TestResult::Fail("revoked GMC programmed hubs");
    }
    if engine.state != State::Failed {
        return TestResult::Fail("revocation quarantines");
    }
    drop(engine);
    if pool.available() != 0 {
        return TestResult::Fail("revoked publication not retained");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_navi31_cancel_timeout_and_revoke_retain_translation_memory
);

fn phoenix_client_faults_preserve_policy_and_ack_the_source_hub() -> TestResult {
    let (_pool, mut e) = fixture_for(Gfx11Die::Phoenix);
    assert_eq!(e.enable_phoenix_faults(), Err(Error::Invalid));
    e.state = State::ClientsReady;
    let policy = 0x555407;
    for (base, regs) in e.layout.bases.into_iter().zip(e.layout.vmhub) {
        for vmid in 0..16 {
            e.io.registers.insert(
                base + u64::from(regs.ctx0_cntl + vmid * regs.ctx_distance) * 4,
                policy,
            );
        }
    }
    e.enable_phoenix_faults().unwrap();
    for (base, regs) in e.layout.bases.into_iter().zip(e.layout.vmhub) {
        for vmid in 0..16 {
            let expected = policy | if (1..=7).contains(&vmid) { 0x2aaa00 } else { 0 };
            assert_eq!(
                e.io.read(base + u64::from(regs.ctx0_cntl + vmid * regs.ctx_distance) * 4),
                expected
            );
        }
    }
    let mut vector =
        crate::amdgpu_ih_phoenix::Vector::decode([0x0300_000a, 0, 0, 23, 0x12345678, 0xa, 0, 0]);
    for (client, source, base, cntl, dummy) in [
        (0x0a, false, 0x10000, 0x15c4, true),
        (0x12, true, 0x20000, 0x708, false),
    ] {
        vector.client = client;
        vector.vmid_source = source;
        let status = base + (cntl + 4) * 4;
        let control = base + cntl * 4;
        e.io.registers.insert(status, 0x80000a);
        e.io.registers.insert(control, 0x1ffc);
        e.io.reads.clear();
        let fault = e.phoenix_fault(&vector).unwrap().unwrap();
        assert_eq!(fault.addr, 0xa12345678000);
        assert_eq!(fault.status, 0x80000a);
        assert_eq!(fault.vmhub, u32::from(source));
        assert_eq!(
            e.io.reads.iter().filter(|&&at| at == status).count(),
            if dummy { 2 } else { 1 }
        );
        assert_eq!(e.io.registers[&control], 0x1ffd);
    }
    let writes = e.io.writes.len();
    vector.source = 1;
    assert_eq!(e.phoenix_fault(&vector), Ok(None));
    assert_eq!(e.io.writes.len(), writes);
    vector.source = 0;
    e.authority.revoke();
    assert_eq!(e.phoenix_fault(&vector), Err(Error::Revoked));
    assert_eq!(e.io.writes.len(), writes);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-client",
    phoenix_client_faults_preserve_policy_and_ack_the_source_hub
);

/// A real dependency handoff: early MMHUB alone, retained while firmware
/// runs, then late GFXHUB without touching MMHUB or its backing pages.
fn gmc_phoenix_mmhub_precedes_psp_and_survives_gfx_handoff() -> TestResult {
    let (_pool, mut engine) = fixture_for(Gfx11Die::Phoenix);
    if run(engine.initialize_mmhub()).is_err()
        || engine.state != State::MmReady
        || engine.state.vmid0_ready()
    {
        return TestResult::Fail("early MMHUB receipt");
    }
    let gfx = engine.layout.bases[0];
    if engine
        .io
        .writes
        .iter()
        .any(|(at, _)| *at >= gfx && *at < 0x20000)
    {
        return TestResult::Fail("GFXHUB touched before PSP");
    }
    // Simulate an owned page being retained across the asynchronous PSP phase.
    engine.io.memory[100] = 0xcafe1234;
    let writes = engine.io.writes.len();
    if run(engine.initialize()).is_err()
        || engine.state != State::Ready
        || engine.io.memory[100] != 0xcafe1234
        || engine.io.writes[writes..]
            .iter()
            .any(|(at, _)| *at >= 0x20000 && *at < 0x30000)
    {
        return TestResult::Fail("late GFX init replaced live MMHUB state");
    }
    if run(engine.initialize_mmhub()) != Err(Error::Busy)
        || run(engine.initialize()) != Err(Error::Busy)
    {
        return TestResult::Fail("handoff replay accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_phoenix_mmhub_precedes_psp_and_survives_gfx_handoff
);

fn gmc_phoenix_rejects_changed_mmhub_after_psp() -> TestResult {
    let (_pool, mut engine) = fixture_for(Gfx11Die::Phoenix);
    if run(engine.initialize_mmhub()).is_err() {
        return TestResult::Fail("early MMHUB init");
    }
    engine
        .io
        .registers
        .insert(0x20000 + u64::from(MM.pt_base) * 4, 0);
    let writes = engine.io.writes.len();
    if run(engine.initialize()) != Err(Error::Invalid)
        || engine.state != State::Failed
        || engine.io.writes.len() != writes
    {
        return TestResult::Fail("changed MMHUB accepted or rewritten");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_phoenix_rejects_changed_mmhub_after_psp
);

/// Linux's MMHUB/MEMSIZE contract must not depend on inherited GFX state
/// or on either hub's stale/all-ones FB_TOP register.
fn gmc_phoenix_uses_memsize_before_gfx_is_ready() -> TestResult {
    let (_pool, mut engine) = fixture_for(Gfx11Die::Phoenix);
    for (bank, reg) in [
        (0x10000, GFX.fb_base),
        (0x10000, GFX.fb_offset),
        (0x10000, GFX.fb_top),
        (0x20000, MM.fb_top),
    ] {
        engine
            .io
            .registers
            .insert(bank + u64::from(reg) * 4, u32::MAX);
    }
    if run(engine.initialize_mmhub()).is_err() || run(engine.initialize()).is_err() {
        return TestResult::Fail("depended on stale GFX/FB_TOP instead of MMHUB + MEMSIZE");
    }
    for (bank, reg) in [
        (0x10000, GFX.fb_base),
        (0x10000, GFX.fb_offset),
        (0x10000, GFX.fb_top),
        (0x20000, MM.fb_top),
    ] {
        if engine.io.reads.contains(&(bank + u64::from(reg) * 4)) {
            return TestResult::Fail("read an unready GFX geometry register or FB_TOP");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_phoenix_uses_memsize_before_gfx_is_ready
);

fn gmc_geometry_rejects_out_of_range_memsize_and_allocations() -> TestResult {
    for (fields, bytes, address) in [
        ([0x800, 0x100], 0, 0x8_0000_4000),
        ([0x800, 0x100], 0x1001, 0x8_0000_4000),
        ([0xff_ffff, 0x100], 32 << 20, 0xffff_ff00_0000),
        ([0x800, 0xff_ffff], 32 << 20, 0x8_0000_4000),
        ([0x800, 0x100], 1 << 30, 0x7_ffff_f000),
        ([0x800, 0x100], 1 << 30, 0x8_3fff_f000),
    ] {
        if Geometry::new(fields, bytes, address, GART_SIZE).is_ok() {
            return TestResult::Fail("MEMSIZE or allocation escaped the 48-bit VRAM aperture");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_geometry_rejects_out_of_range_memsize_and_allocations
);

/// An s0ix cycle of MMHUB (`mmhub_v3_0_1_gart_disable`, then the MMHUB half of
/// `gmc_v11_0_gart_enable`). The suspend turns off the contexts with their
/// fault interrupts, the L1 TLB, the advanced driver model and the L2 cache,
/// and clears L2_CNTL3. The resume puts every MMHUB register back, the client
/// contexts and their faults included. The GFX hub is never written, since
/// GFXOFF keeps it.
fn gmc_phoenix_s0ix_cycle_restores_mmhub_alone() -> TestResult {
    let (_pool, mut engine) = fixture_for(Gfx11Die::Phoenix);
    for (base, regs) in engine.layout.bases.into_iter().zip(engine.layout.vmhub) {
        let ack = regs.inv_eng0_ack + regs.eng_distance * hub::KERNEL_INVALIDATE_ENGINE;
        engine
            .io
            .registers
            .insert(base + u64::from(ack) * 4, 0xffff);
    }
    if engine.suspend_mmhub() != Err(Error::Busy)
        || run(engine.initialize_mmhub()).is_err()
        || run(engine.initialize()).is_err()
        || run(engine.prepare_clients()).is_err()
        || engine.enable_phoenix_faults().is_err()
    {
        return TestResult::Fail("bring-up, or a suspend before it");
    }
    let (layout, before, from) = (
        engine.layout,
        engine.io.registers.clone(),
        engine.io.writes.len(),
    );
    let (mm, contexts) = (layout.hubs[1], layout.vmhub[1]);
    let at = |reg: u32| layout.bases[1] + u64::from(reg) * 4;
    if run(engine.resume_mmhub()) != Err(Error::Busy) || engine.suspend_mmhub().is_err() {
        return TestResult::Fail("resume before suspend, or the suspend");
    }
    let reg = |reg: u32| engine.io.registers.get(&at(reg)).copied().unwrap_or(0);
    if (0..16).any(|c| reg(contexts.ctx0_cntl + c * contexts.ctx_distance) != 0)
        || reg(mm.l1) & 0x41 != 0
        || reg(mm.l2) & 1 != 0
        || reg(mm.l2_3) != 0
    {
        return TestResult::Fail("mmhub_v3_0_1_gart_disable");
    }
    // S0i3 took the client contexts' tables with it.
    for c in 1..16 {
        let table = at(contexts.ctx0_pt_base_lo + c * contexts.ctx_addr_distance);
        engine.io.registers.insert(table, 0);
    }
    if engine.suspend_mmhub() != Err(Error::Busy) || run(engine.resume_mmhub()).is_err() {
        return TestResult::Fail("a second suspend, or the resume");
    }
    let cycle = &engine.io.writes[from..];
    // The invalidation request is a command, not a setting.
    if before.iter().any(|(address, value)| {
        *address != at(mm.inv_req) && engine.io.registers.get(address) != Some(value)
    }) {
        return TestResult::Fail("a register is not as it was");
    }
    if cycle
        .iter()
        .any(|(address, _)| (0x10000..0x20000).contains(address))
        || !cycle.contains(&(at(mm.inv_req), invalidate_request(0)))
        || engine.state != State::ClientsReady
    {
        return TestResult::Fail("the GFX hub was written, or VMID 0 was not flushed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_phoenix_s0ix_cycle_restores_mmhub_alone
);

/// A resume whose TLB flush gets no answer reports it and leaves the hub
/// marked as suspended, so nothing takes it for a working one.
fn gmc_phoenix_s0ix_resume_reports_a_dead_hub() -> TestResult {
    let (_pool, mut engine) = fixture_for(Gfx11Die::Phoenix);
    if run(engine.initialize_mmhub()).is_err()
        || run(engine.initialize()).is_err()
        || engine.suspend_mmhub().is_err()
    {
        return TestResult::Fail("the suspend");
    }
    engine.io.stall = Some(0x20000 + u64::from(MM.inv_sem) * 4);
    if run(engine.resume_mmhub()) != Err(Error::Timeout) || !engine.mmhub_suspended {
        return TestResult::Fail("a dead hub counted as resumed");
    }
    engine.io.stall = None;
    if run(engine.resume_mmhub()).is_err() || engine.mmhub_suspended {
        return TestResult::Fail("a second try did not resume it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gmc-navi31",
    gmc_phoenix_s0ix_resume_reports_a_dead_hub
);
