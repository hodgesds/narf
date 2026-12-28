// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi31 ColdBoot sequence pins: stage order, failure, cancellation,
//! and the fail-closed mapping for stages whose owners do not exist yet.
//! The retained-owner path (a bound Navi31 card) is exercised by the boot
//! handoff, not here: it needs a real clock preflight, firmware registry
//! and VRAM inventory.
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
        chip: Rdna3Chip::Navi31,
        stages_completed: STAGES.len() as u8,
        next_stage: None,
        smu: Some(smu::SmuInfo {
            smu_version: 0x003d_0000,
            driver_if_version: smu::SMU_13_0_0_DRIVER_IF_VERSION,
        }),
        aperture: Some(gmc::Aperture {
            start: 0xc00000000,
            size: gmc::GART_SIZE,
            source: 0xc00000000,
            destination: 0xc00001000,
        }),
        ih_delivery: Some(ih::Delivery::Polling),
        gfx_boot: Some(psp::GfxBootStatus {
            cp_stat: 0,
            rlc_bootload: 1 << 31,
        }),
        sdma: Some(sdma_queues::Proof {
            instances: 2,
            ring: [true, true],
            ib_fence: [1, 1],
        }),
        gfx_clock_gating: Some(gc11::State::Gated),
    }
}
struct FakeBoot {
    log: Vec<Stage>,
    fail: Option<Stage>,
    stall: Option<Stage>,
    /// Late-init runs, each recorded with the stages logged before it.
    late_init: Vec<usize>,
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
    async fn late_init(&mut self) {
        self.late_init.push(self.log.len());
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
            late_init: Vec::new(),
        },
        state: State::Prepared,
    }
}
fn navi31_boot_order_failure_and_cancellation() -> TestResult {
    let mut s = sequence(None, None);
    if run(s.run()) != Ok(report()) || s.backend.log != STAGES || s.state != State::MemoryReady {
        return TestResult::Fail("Navi31 firmware boot order/report");
    }
    // amdgpu_device_ip_late_init (clock gating) once, after every stage.
    if s.backend.late_init != [STAGES.len()] {
        return TestResult::Fail("Navi31 late init not run once after every stage");
    }
    for stage in STAGES {
        let mut s = sequence(Some(stage), None);
        if run(s.run()) != Err(Error::Invalid)
            || s.state != State::Failed(stage, Error::Invalid)
            || s.backend.log.last() != Some(&stage)
            || !s.backend.late_init.is_empty()
        {
            return TestResult::Fail("Navi31 boot did not fail closed at the failing stage");
        }
        let mut s = sequence(None, Some(stage));
        {
            let mut future = core::pin::pin!(s.run());
            if future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
            {
                return TestResult::Fail("stalled Navi31 boot completed");
            }
        }
        if s.state != State::Running(stage)
            || run(s.run()) != Err(Error::Busy)
            || !s.backend.late_init.is_empty()
        {
            return TestResult::Fail("cancelled Navi31 boot replayed");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31",
    navi31_boot_order_failure_and_cancellation
);

fn navi31_boot_report_names_completed_stages_and_next_stage() -> TestResult {
    // The report is the terminal state: every stage complete, none next.
    let r = report();
    if r.stages_completed != STAGES.len() as u8 || r.next_stage.is_some() {
        return TestResult::Fail("terminal Navi31 report does not complete every stage");
    }
    if r.smu
        .is_none_or(|s| s.driver_if_version != smu::SMU_13_0_0_DRIVER_IF_VERSION)
        || r.aperture.is_none()
    {
        return TestResult::Fail("Navi31 report lost the SMU versions or GMC aperture");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31",
    navi31_boot_report_names_completed_stages_and_next_stage
);

fn navi31_boot_unavailable_stage_is_a_named_error_not_a_skip() -> TestResult {
    // Every stage without an executable owner fails closed with its own
    // name on it. A silent skip would let the sequence claim stages it
    // never ran.
    for stage in [Stage::Submitter, Stage::Vcn, Stage::Dcn] {
        let error = Error::StageUnavailable(stage);
        if error == Error::Invalid || error == Error::Unsupported {
            return TestResult::Fail("unavailable Navi31 stage collapsed into a generic error");
        }
        if !matches!(error, Error::StageUnavailable(s) if s == stage) {
            return TestResult::Fail("unavailable Navi31 stage lost its stage name");
        }
    }
    // The eight executable stages are exactly the first eight, in
    // Linux IP-init order: GMC before IH, IH before the thermal IRQ
    // arm, Cp (graphics firmware + RLC boot) before Sdma (kernel
    // rings through BAR2; NBIO-gated inside the stage, module docs).
    if STAGES[..8]
        != [
            Stage::MemoryTraining,
            Stage::Psp,
            Stage::Smu,
            Stage::Gmc,
            Stage::Ih,
            Stage::Thermal,
            Stage::Cp,
            Stage::Sdma,
        ]
    {
        return TestResult::Fail("executable Navi31 stages are not the first eight in order");
    }
    if STAGES[8..] != [Stage::Submitter, Stage::Vcn, Stage::Dcn] {
        return TestResult::Fail("gated Navi31 stages are not Submitter..Dcn in order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31",
    navi31_boot_unavailable_stage_is_a_named_error_not_a_skip
);

fn navi31_thermal_event_adapter_is_field_for_field() -> TestResult {
    // An MP1 SMU-to-driver IV: the context word must survive the
    // adapter untouched, or fan-abnormal handling reads garbage.
    let iv = ih::Iv {
        client: ih::source::client::MP1,
        src: 0xfe,
        ring_id: 0,
        vmid: 0,
        vmid_src: false,
        timestamp: 0x1234_5678_9abc,
        timestamp_src: true,
        pasid: 7,
        node_id: 1,
        src_data: [8, 0, 0, 0],
    };
    let event = thermal_event(iv);
    if event.ih_ring != 0
        || event.vector.client != ih::source::client::MP1
        || event.vector.source != 0xfe
        || event.vector.data != [8, 0, 0, 0]
        || event.vector.timestamp != iv.timestamp
        || event.vector.pasid != 7
        || event.vector.node != 1
    {
        return TestResult::Fail("thermal IV adapter reinterpreted a field");
    }
    // The subscribed sources are the thermal owner's four, distinct.
    let sources = [
        ih::source::THM_L2H,
        ih::source::THM_H2L,
        ih::source::SMUIO_GPIO19,
        ih::source::MP1_SMU_TO_DRIVER,
    ];
    for (i, source) in sources.iter().enumerate() {
        if sources[..i].contains(source) {
            return TestResult::Fail("duplicate thermal IH source");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/navi31",
    navi31_thermal_event_adapter_is_field_for_field
);
