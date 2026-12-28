// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Mes(MesCommand),
    HungList,
    Dequeue,
    ResetPipe,
    Restore,
    TestRing,
}

const HUNG_LIST: u64 = 0x80_0000_3000;

/// The steps of a reset, with chosen steps failing.
#[derive(Default)]
struct Recorder {
    steps: Vec<Step>,
    /// The answer to the MES command of this number, if not success.
    mes: Option<(usize, MesError)>,
    /// MES left a command unanswered.
    pending: bool,
    stuck_queue: bool,
    dead_ring: bool,
}
impl QueueReset for Recorder {
    async fn mes(&mut self, command: MesCommand) -> Result<(), MesError> {
        if self.pending {
            return Err(MesError::Busy);
        }
        let commands = self.steps.iter().filter(|s| matches!(s, Step::Mes(_)));
        let failure = self.mes.filter(|&(at, _)| at == commands.count());
        self.steps.push(Step::Mes(command));
        self.pending = failure.is_some_and(|(_, error)| error == MesError::Timeout);
        failure.map_or(Ok(()), |(_, error)| Err(error))
    }
    fn hung_list(&mut self) -> Result<u64, Error> {
        self.steps.push(Step::HungList);
        Ok(HUNG_LIST)
    }
    async fn dequeue(&mut self) -> Result<(), Error> {
        self.steps.push(Step::Dequeue);
        if self.stuck_queue {
            return Err(Error::Busy);
        }
        Ok(())
    }
    async fn reset_pipe(&mut self) -> Result<(), Error> {
        self.steps.push(Step::ResetPipe);
        Ok(())
    }
    fn restore(&mut self) -> Result<(), Error> {
        self.steps.push(Step::Restore);
        Ok(())
    }
    async fn test_ring(&mut self) -> Result<(), Error> {
        self.steps.push(Step::TestRing);
        if self.dead_ring {
            return Err(Error::GfxRing { observed: 0 });
        }
        Ok(())
    }
}

fn queue(queue_type: MesQueueType) -> MesMapLegacyQueueArgs {
    MesMapLegacyQueueArgs {
        pipe_id: 0,
        queue_id: 0,
        doorbell_offset: 0x116,
        mqd_addr: 0x80_0000_1000,
        wptr_addr: 0x80_0000_2008,
        queue_type,
    }
}
fn run<F: Future>(future: F) -> F::Output {
    narf_scheduler::block_on_spin(future)
}

/// `gfx_v11_0_reset_kgq`: one RESET for the queue and the job's VMID, then the
/// ring test. The queue counts as reset only if MES says so and the ring runs.
fn phoenix_graphics_queue_reset_is_one_mes_command_and_a_ring_test() -> TestResult {
    let gfx = queue(MesQueueType::Gfx);
    let reset = || Step::Mes(mes::reset_legacy_gfx(&gfx, 5));
    let mut hw = Recorder::default();
    assert_eq!(run(reset_graphics(&mut hw, &gfx, 5)), Ok(()));
    assert_eq!(hw.steps, [reset(), Step::Restore, Step::TestRing]);
    for error in [MesError::Rejected, MesError::Timeout] {
        let mut hw = Recorder {
            mes: Some((0, error)),
            ..Default::default()
        };
        assert_eq!(
            run(reset_graphics(&mut hw, &gfx, 5)),
            Err(Error::Mes(error))
        );
        assert_eq!(hw.steps, [reset()]);
    }
    let mut hw = Recorder {
        dead_ring: true,
        ..Default::default()
    };
    assert_eq!(
        run(reset_graphics(&mut hw, &gfx, 5)),
        Err(Error::GfxRing { observed: 0 })
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-ring-reset",
    phoenix_graphics_queue_reset_is_one_mes_command_and_a_ring_test
);

/// `amdgpu_gfx_reset_mes_compute`: gangs stand still while the queue is
/// dequeued, unmapped, set up afresh and mapped. The pipe is reset only for a
/// queue that does not let go, and hung queues are looked for only if MES
/// could not suspend them. Older schedulers have no such suspend.
fn phoenix_compute_queue_reset_follows_the_linux_steps() -> TestResult {
    let compute = queue(MesQueueType::Compute);
    let suspend = || Step::Mes(mes::suspend_all_gangs());
    let detect = || Step::Mes(mes::detect_hung_queues(MesQueueType::Compute, HUNG_LIST));
    let unmap = |version| Step::Mes(mes::unmap_reset_queue(&compute, version));
    let map = || Step::Mes(mes::map_legacy_queue(&compute));
    let resume = || Step::Mes(mes::resume_all_gangs());

    let mut hw = Recorder::default();
    assert_eq!(run(reset_compute(&mut hw, &compute, 0x63)), Ok(()));
    assert_eq!(
        hw.steps,
        [
            suspend(),
            Step::Dequeue,
            unmap(0x63),
            Step::Restore,
            map(),
            resume(),
            Step::TestRing,
        ]
    );
    let mut hw = Recorder {
        mes: Some((0, MesError::Rejected)),
        stuck_queue: true,
        ..Default::default()
    };
    assert_eq!(run(reset_compute(&mut hw, &compute, 0x63)), Ok(()));
    assert_eq!(
        hw.steps,
        [
            suspend(),
            Step::HungList,
            detect(),
            Step::Dequeue,
            Step::ResetPipe,
            unmap(0x63),
            Step::Restore,
            map(),
            resume(),
            Step::TestRing,
        ]
    );
    let mut hw = Recorder::default();
    assert_eq!(run(reset_compute(&mut hw, &compute, 0x62)), Ok(()));
    assert_eq!(
        hw.steps,
        [
            Step::Dequeue,
            unmap(0x62),
            Step::Restore,
            map(),
            Step::TestRing,
        ]
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-ring-reset",
    phoenix_compute_queue_reset_follows_the_linux_steps
);

/// A command that MES refuses or does not answer fails the reset. Nothing more
/// is done to the queue, but the gangs are resumed where MES still listens.
fn phoenix_compute_queue_reset_stops_when_mes_does_not_answer() -> TestResult {
    let compute = queue(MesQueueType::Compute);
    // Suspend, unmap, map.
    for (at, steps) in [(0, 1), (1, 3), (2, 5)] {
        let mut hw = Recorder {
            mes: Some((at, MesError::Timeout)),
            ..Default::default()
        };
        assert_eq!(
            run(reset_compute(&mut hw, &compute, 0x63)),
            Err(Error::Mes(MesError::Timeout))
        );
        assert_eq!(hw.steps.len(), steps);
    }
    let mut hw = Recorder {
        mes: Some((1, MesError::Rejected)),
        ..Default::default()
    };
    assert_eq!(
        run(reset_compute(&mut hw, &compute, 0x63)),
        Err(Error::Mes(MesError::Rejected))
    );
    assert_eq!(hw.steps.len(), 4);
    assert_eq!(hw.steps[3], Step::Mes(mes::resume_all_gangs()));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-ring-reset",
    phoenix_compute_queue_reset_stops_when_mes_does_not_answer
);

const GC0: u32 = 0x1000;
const GC1: u32 = 0x4_0000;
const ACTIVE_AT: u64 = 0x1000 + 0x1fab * 4;
const DEQUEUE_AT: u64 = 0x1000 + 0x1fc1 * 4;
const WAVES_AT: u64 = 0x1000 + 0x1f73 * 4;
const SELECT_AT: u64 = 0x4_0000 + 0x0900 * 4;
const CONTROL_AT: u64 = 0x4_0000 + 0x0802 * 4;

/// The MEC registers of a reset, the HQD ones behind the selector.
#[derive(Default)]
struct Mec {
    selected: u32,
    control: u32,
    /// How often CP_HQD_ACTIVE still reads as set.
    busy_reads: usize,
    /// Selection, register and value of each write but the selector's.
    writes: Vec<(u32, u64, u32)>,
}
impl RegisterIo for Mec {
    fn read(&mut self, at: u64) -> Result<u32, Error> {
        Ok(match at {
            SELECT_AT => self.selected,
            CONTROL_AT => self.control,
            ACTIVE_AT if self.busy_reads > 0 => {
                self.busy_reads -= 1;
                1
            }
            ACTIVE_AT => 0,
            _ => return Err(Error::Invalid),
        })
    }
    fn write(&mut self, at: u64, value: u32) -> Result<(), Error> {
        if at == SELECT_AT {
            self.selected = value;
            return Ok(());
        }
        if at == CONTROL_AT {
            self.control = value;
        }
        self.writes.push((self.selected, at, value));
        Ok(())
    }
}
fn banks() -> Banks {
    Banks {
        gc0: GC0,
        gc1: GC1,
        sdma0: 0,
        nbio: 0,
        nbio_pcie: 0,
        rsmu: 0,
        sdma_range: 0,
        nbio_common: 0,
    }
}

/// `mes_v11_0_reset_queue_mmio`: ask the selected HQD to reset its waves and
/// let go, and wait a bounded time until it is inactive.
fn phoenix_compute_dequeue_waits_for_the_selected_queue() -> TestResult {
    let selection = meshw::grbm_select(1, 0, 0, 0);
    let expected = [(selection, DEQUEUE_AT, 2), (selection, WAVES_AT, 1)];
    let mut mec = Mec {
        busy_reads: 3,
        ..Default::default()
    };
    let result = run(dequeue_hqd(
        &mut mec,
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
        banks(),
        selection,
    ));
    assert_eq!(result, Ok(()));
    assert_eq!((mec.busy_reads, mec.selected), (0, 0));
    assert_eq!(mec.writes, expected);
    let mut mec = Mec {
        busy_reads: usize::MAX,
        ..Default::default()
    };
    let result = run(dequeue_hqd(
        &mut mec,
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
        banks(),
        selection,
    ));
    assert_eq!(result, Err(Error::Busy));
    assert_eq!(mec.selected, 0);
    assert_eq!(mec.writes, expected);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-ring-reset",
    phoenix_compute_dequeue_waits_for_the_selected_queue
);

/// `mes_v11_0_reset_compute_pipe_mmio`: while pipe 0 of MEC 1 is held in
/// reset, all of its four queues are cleared. Its other control bits stay.
fn phoenix_compute_pipe_reset_clears_its_queues() -> TestResult {
    const LIVE: u32 = 1 << 28;
    let mut mec = Mec {
        control: LIVE,
        ..Default::default()
    };
    assert_eq!(reset_mec_pipe(&mut mec, banks()), Ok(()));
    let mut expected = alloc::vec![(0, CONTROL_AT, LIVE | 1 << 16)];
    for queue in 0..4 {
        let selection = meshw::grbm_select(1, 0, queue, 0);
        expected.extend([(selection, ACTIVE_AT, 0), (selection, DEQUEUE_AT, 0)]);
    }
    expected.push((0, CONTROL_AT, LIVE));
    assert_eq!(mec.writes, expected);
    assert_eq!(mec.selected, 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-ring-reset",
    phoenix_compute_pipe_reset_clears_its_queues
);
