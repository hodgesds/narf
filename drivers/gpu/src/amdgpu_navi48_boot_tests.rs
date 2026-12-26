// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use core::{
    future::Future,
    task::{Context, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};

fn run<T>(f: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}
fn report() -> Report {
    Report {
        interrupts: ih::Report {
            ring_addresses: [0x800500000, 0x800540000],
            ring_bytes: [256 * 1024, 16 * 1024],
            consumed: [0; 2],
            host_interrupts: false,
        },
        queues: queues::Proof {
            graphics_fence: 0x9070cafe,
            compute_fence: 0x9070beef,
            written_bytes: 128,
        },
        setup: setup::Report {
            revision: 0,
            clear_state_address: 0x800300000,
            clear_state_dwords: 75,
        },
        mes: mes::Report {
            versions: [0x308b; 2],
            completed: [5, 3],
        },
        rs64: rs64::Starts {
            pfp: 0x1000,
            me: 0x2000,
            mec: 0x3000,
        },
        topology: topology::Topology {
            active_cus: 64,
            active_arrays: 0xff,
            cu_bitmap: [[0xff, 0xff, 0, 0]; 4],
            enabled_rb_mask: 0xffff,
            gb_addr_config: 0x2644_2043,
        },
        smu: smu::Versions {
            firmware: 0x684c00,
            interface: 0x2e,
        },
        graphics: psp::GfxBootStatus {
            cp_stat: 0,
            rlc_bootload: 1 << 31,
        },
        power: smu::PowerStatus {
            allowed: 1,
            enabled: 1,
            gfx_min_mhz: 500,
            gfx_max_mhz: 3100,
            uclk_mhz: None,
        },
        dmub: dmub::Status {
            firmware_version: 0x0a000c00,
            boot_status: 3,
            inbox: 0x800400000,
            outbox: 0x800402000,
            capabilities: None,
        },
        media: psp::MediaFirmware {
            vcn: Some(0x800100000),
            dmcub: Some(0x800200000),
            vcn1: None,
        },
        aperture: gmc::Aperture {
            start: 0xc00000000,
            size: gmc::GART_SIZE,
            source: 0xc00000000,
            destination: 0xc00001000,
        },
        dma: sdma::Proof {
            copied_bytes: 64,
            fence: 0x90700048,
            read_pointer: 128,
        },
    }
}
struct FakeBoot {
    log: Vec<Stage>,
    fail: Option<Stage>,
    stall: Option<Stage>,
}
impl Backend for FakeBoot {
    async fn step(&mut self, stage: Stage) -> Result<(), Error> {
        self.log.push(stage);
        if self.stall == Some(stage) {
            core::future::pending::<()>().await;
        }
        if self.fail == Some(stage) {
            Err(Error::Invalid)
        } else {
            Ok(())
        }
    }
    fn report(&self) -> Result<Report, Error> {
        Ok(report())
    }
}
fn sequence(fail: Option<Stage>, stall: Option<Stage>) -> Sequence<FakeBoot> {
    Sequence {
        backend: FakeBoot {
            log: Vec::new(),
            fail,
            stall,
        },
        state: State::Prepared,
    }
}
fn navi48_boot_order_failure_and_cancellation() -> TestResult {
    let mut s = sequence(None, None);
    if run(s.run()) != Ok(report()) || s.backend.log != STAGES || s.state != State::MemoryReady {
        return TestResult::Fail("Navi48 firmware boot order/report");
    }
    if run(s.run()) != Err(Error::Busy) || s.backend.log.len() != STAGES.len() {
        return TestResult::Fail("completed cold boot replayed");
    }
    for (i, stage) in STAGES.into_iter().enumerate() {
        let mut s = sequence(Some(stage), None);
        if run(s.run()) != Err(Error::Invalid)
            || s.state != State::Failed(stage, Error::Invalid)
            || s.backend.log != STAGES[..=i]
            || run(s.run()) != Err(Error::Busy)
        {
            return TestResult::Fail("failed stage continued or replayed");
        }
        let mut s = sequence(None, Some(stage));
        {
            let mut f = core::pin::pin!(s.run());
            if f.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
            {
                return TestResult::Fail("blocked stage completed");
            }
        }
        if s.state != State::Running(stage)
            || s.backend.log != STAGES[..=i]
            || run(s.run()) != Err(Error::Busy)
        {
            return TestResult::Fail("cancelled cold boot continued or replayed");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48_boot",
    navi48_boot_order_failure_and_cancellation
);

/// The 21 ColdBoot stages are one shared sequence for both RDNA4 dies:
/// there is a single `STAGES` const and no die parameter anywhere in the
/// sequencer, so GC 12.0.0 (Navi44) runs exactly this order, with per-die
/// differences handled inside the stage owners (see the lane 3 record).
/// The sequencer itself takes no GPU, so a Navi44-shaped run would only
/// assert the fake's own report back; the only die input in the boot file
/// is `draw_inputs`, which needs a real MemoryReady run and is not
/// fixture-testable here.
fn navi44_boot_shares_navi48_stage_sequence() -> TestResult {
    if STAGES
        != [
            Stage::MemoryTraining,
            Stage::Sos,
            Stage::Ring,
            Stage::TrustedMemory,
            Stage::Smc,
            Stage::SmuVersions,
            Stage::ReadBoard,
            Stage::UploadBoard,
            Stage::StopDmub,
            Stage::Graphics,
            Stage::RlcBoot,
            Stage::ConfigureRs64,
            Stage::PowerSetup,
            Stage::ReadTopology,
            Stage::MemoryTranslation,
            Stage::InterruptRings,
            Stage::DmaProof,
            Stage::SetupGraphics,
            Stage::StartMes,
            Stage::KernelQueueProof,
            Stage::StartDmub,
        ]
    {
        return TestResult::Fail("ColdBoot stage sequence is not the shared 21-stage order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48_boot",
    navi44_boot_shares_navi48_stage_sequence
);

/// The reserve follows the original aperture, with a 32 MiB floor and
/// 512 MiB cap, after existing owners and requested media have been charged.
fn navi48_client_vram_keeps_a_bounded_driver_reserve() -> TestResult {
    const MIB: u64 = 1 << 20;
    if driver_reserve(256 * MIB, 150 * MIB) != 32 * MIB
        || driver_reserve(1024 * MIB, 800 * MIB) != 128 * MIB
        || driver_reserve(15 << 30, 12 << 30) != 512 * MIB
        || driver_reserve(256 * MIB, 16 * MIB) != 16 * MIB
        || driver_reserve(256 * MIB, 0) != 0
    {
        return TestResult::Fail("driver VRAM reserve");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48_boot",
    navi48_client_vram_keeps_a_bounded_driver_reserve
);

/// Recovery builds a fresh owner while retaining the old one. Bound the
/// by-value owner/result to leave room for nested frames on the 64 KiB ARM
/// boot stack; actual stack use still depends on compiler-generated frames.
fn navi48_boot_recovery_owner_has_bounded_stack_payload() -> TestResult {
    let owner = core::mem::size_of::<ColdBoot>();
    let result = core::mem::size_of::<Result<ColdBoot, Error>>();
    if owner > 16 * 1024 || result > 16 * 1024 {
        use core::fmt::Write;
        let _ = writeln!(
            narf_console::Writer,
            "Navi48 owner bytes={owner} result bytes={result}"
        );
        return TestResult::Fail("Navi48 recovery owner exceeds stack budget");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48_boot",
    navi48_boot_recovery_owner_has_bounded_stack_payload
);

/// psp_update_fw_reservation's pins land in the CPU-visible pool, the pool
/// past the BAR, or both, and fail closed as amdgpu_bo_create_kernel_at.
fn navi48_fw_reservation_pins_both_pools() -> TestResult {
    let map = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(0),
        virt: 0,
        len: 1 << 20,
        kind: narf_bus::BarKind::Mmio32 { prefetchable: true },
    };
    let vram = 4 << 20;
    // SAFETY: bookkeeping-only pools; no mapping access is performed.
    let (pool, unmapped) = unsafe {
        (
            Pool::from_owned_range(map, 0x8_0000_0000).unwrap(),
            crate::amdgpu_vram::UnmappedPool::from_owned(0x8_0010_0000, 3 << 20, &[]).unwrap(),
        )
    };
    let held = pool.reserve(4096).unwrap();
    if pin_vram(&pool, Some(&unmapped), vram, 0..0).is_err()
        || pin_vram(&pool, Some(&unmapped), vram, 3 << 20..5 << 20) != Err(Error::Allocation)
        || pin_vram(&pool, None, vram, 3 << 20..4 << 20) != Err(Error::Allocation)
        || pin_vram(&pool, Some(&unmapped), vram, 0..4096) != Err(Error::Allocation)
    {
        return TestResult::Fail("fw reservation pinned where Linux fails");
    }
    if pin_vram(&pool, Some(&unmapped), vram, (1 << 20) - 8192..2 << 20).is_err()
        || pin_vram(&pool, Some(&unmapped), vram, 3 << 20..4 << 20).is_err()
        || pool.available() != (1 << 20) - 3 * 4096
        || unmapped.available() != 1 << 20
    {
        return TestResult::Fail("fw reservation split across the BAR");
    }
    drop(held);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48_boot",
    navi48_fw_reservation_pins_both_pools
);

fn navi48_client_chunk_preserves_floor_after_actual_variable_owner_claims() -> TestResult {
    use narf_bus::MmioRegion;
    use narf_memory::PhysAddr;
    const MIB: u64 = 1 << 20;
    for (held, wanted) in [(160 * MIB, true), (160 * MIB + 4096, false)] {
        // SAFETY: metadata-only Pool; no mapping read/write occurs.
        let pool = unsafe {
            Pool::from_owned_range(
                MmioRegion {
                    phys: PhysAddr::new(0x90000000),
                    virt: 0,
                    len: 256 * MIB,
                    kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
                },
                0x8_0000_0000,
            )
        }
        .unwrap();
        let occupied = pool.reserve(held).unwrap();
        let before = pool.available();
        match reserve_client_chunk(&pool) {
            Ok(chunk) => {
                assert!(wanted);
                assert_eq!(chunk.size(), 64 * MIB);
                assert_eq!(pool.available(), 32 * MIB);
                drop(chunk);
            }
            Err(Error::Allocation) => assert!(!wanted),
            other => panic!("client admission {other:?}"),
        }
        assert_eq!(pool.available(), before);
        drop(occupied);
        assert_eq!(pool.available(), 256 * MIB);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi48",
    navi48_client_chunk_preserves_floor_after_actual_variable_owner_claims
);
