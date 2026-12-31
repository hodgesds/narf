// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Flush / FUA / clean-shutdown smokes: the shutdown register protocol and
//! quiesce ordering against a model controller, then the real Flush, FUA
//! write and CC.SHN shutdown on QEMU's controllers.

use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::shutdown::{self, CtrlRegs, ShutdownOutcome};

/// Model controller: records every event (flushes and CC writes) in one
/// log, and reports SHST complete `delay` CSTS reads after SHN was set.
struct ModelCtrl<'a> {
    log: &'a IrqSafeSpinLock<Vec<&'static str>>,
    cc: Cell<u32>,
    shn_reads: Cell<u32>,
    delay: u32,
    gone: bool,
}

impl CtrlRegs for ModelCtrl<'_> {
    fn read_cc(&self) -> u32 {
        self.cc.get()
    }
    fn write_cc(&self, v: u32) {
        if v & shutdown::CC_SHN_MASK == shutdown::CC_SHN_NORMAL {
            self.log.lock().push("shn");
        }
        self.cc.set(v);
    }
    fn read_csts(&self) -> u32 {
        if self.gone {
            return u32::MAX;
        }
        if self.cc.get() & shutdown::CC_SHN_MASK == 0 {
            return 1; // RDY
        }
        let n = self.shn_reads.get() + 1;
        self.shn_reads.set(n);
        if n > self.delay {
            self.log.lock().push("shst-complete");
            1 | shutdown::CSTS_SHST_CMPLT
        } else {
            1 | (1 << 2) // shutdown processing occurring
        }
    }
}

/// `spin` model: poll up to `ms` times (one poll per "millisecond").
fn model_spin(cond: &mut dyn FnMut() -> bool, ms: u64) -> bool {
    (0..ms).any(|_| cond())
}

fn model<'a>(log: &'a IrqSafeSpinLock<Vec<&'static str>>, delay: u32) -> ModelCtrl<'a> {
    ModelCtrl {
        log,
        cc: Cell::new(shutdown::CC_EN),
        shn_reads: Cell::new(0),
        delay,
        gone: false,
    }
}

/// Every namespace is flushed — each flush completing before the next
/// step — before CC.SHN is written; SHN is then held until CSTS.SHST
/// reports complete; no flush is sent without a VWC; the budget, a vanished
/// function and a disabled controller are all bounded.
fn smoke_nvme_shutdown_model() -> TestResult {
    let log = IrqSafeSpinLock::new(Vec::new());
    let regs = model(&log, 3);
    let report = shutdown::quiesce(
        &[1, 4],
        shutdown::VWC_PRESENT,
        &mut |nsid| -> Result<(), ()> {
            log.lock().push(if nsid == 1 { "flush1" } else { "flush4" });
            Ok(())
        },
        &regs,
        5_000,
        &mut model_spin,
    );
    if report.shutdown != ShutdownOutcome::Complete
        || report.flushes != vec![(1, Ok(())), (4, Ok(()))]
    {
        return TestResult::Fail("quiesce did not flush both namespaces and complete SHN");
    }
    if *log.lock() != ["flush1", "flush4", "shn", "shst-complete"] {
        return TestResult::Fail("flush must complete before SHN, and SHN wait for SHST");
    }
    if regs.cc.get() & shutdown::CC_SHN_MASK != shutdown::CC_SHN_NORMAL
        || regs.cc.get() & shutdown::CC_EN == 0
    {
        return TestResult::Fail("CC must carry SHN=normal with EN kept");
    }
    // No VWC: no flush, SHN still sent. A failing flush still gets SHN.
    let log2 = IrqSafeSpinLock::new(Vec::new());
    let r2 = shutdown::quiesce(
        &[1],
        0,
        &mut |_| -> Result<(), ()> { Err(()) },
        &model(&log2, 0),
        5_000,
        &mut model_spin,
    );
    if !r2.flushes.is_empty() || *log2.lock() != ["shn", "shst-complete"] {
        return TestResult::Fail("a write-through controller must not be flushed");
    }
    let log3 = IrqSafeSpinLock::new(Vec::new());
    let r3 = shutdown::quiesce(
        &[1],
        shutdown::VWC_PRESENT,
        &mut |_| -> Result<(), ()> { Err(()) },
        &model(&log3, 0),
        5_000,
        &mut model_spin,
    );
    if r3.shutdown != ShutdownOutcome::Complete || r3.flushes != vec![(1, Err(()))] {
        return TestResult::Fail("a failed flush must not skip the shutdown");
    }
    // Bounded: SHST never completes inside the budget.
    let log4 = IrqSafeSpinLock::new(Vec::new());
    if shutdown::normal_shutdown(&model(&log4, 1_000), 100, &mut model_spin)
        != ShutdownOutcome::TimedOut
    {
        return TestResult::Fail("SHST wait not bounded by the timeout");
    }
    let log5 = IrqSafeSpinLock::new(Vec::new());
    let mut gone = model(&log5, 0);
    gone.gone = true;
    if shutdown::normal_shutdown(&gone, 100, &mut model_spin) != ShutdownOutcome::Gone {
        return TestResult::Fail("all-ones CSTS must report the function gone");
    }
    let log6 = IrqSafeSpinLock::new(Vec::new());
    let off = model(&log6, 0);
    off.cc.set(0);
    if shutdown::normal_shutdown(&off, 100, &mut model_spin) != ShutdownOutcome::NotEnabled
        || !log6.lock().is_empty()
    {
        return TestResult::Fail("a disabled controller must not be sent SHN");
    }
    // Linux shutdown_timeout: clamp(RTD3E s, 5, 60), 5 s when unreported.
    if shutdown::shutdown_timeout_ms(0) != 5_000
        || shutdown::shutdown_timeout_ms(2_000_000) != 5_000
        || shutdown::shutdown_timeout_ms(8_000_000) != 8_000
        || shutdown::shutdown_timeout_ms(200_000_000) != 60_000
    {
        return TestResult::Fail("shutdown timeout differs from Linux's RTD3E clamp");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_shutdown_model);

/// On QEMU's controllers: a Flush is sent and completes when VWC is set
/// (QEMU reports one), the registry's `flush` / `write_fua` / caps reach
/// the controller, and a FUA write reads back.
fn smoke_nvme_flush_qemu() -> TestResult {
    if super::controller_count() < 2 {
        return TestResult::Skip("needs the kernel-test NVMe controllers");
    }
    let Some(dev) = narf_block::find_block_device("nvme1n1") else {
        return TestResult::Fail("nvme1n1 not registered");
    };
    let vwc = super::with_controller_at(1, |c| c.has_volatile_write_cache()).unwrap_or(false);
    if dev.capabilities().volatile_cache != vwc || !dev.capabilities().fua {
        return TestResult::Fail("capabilities do not report the controller's VWC / FUA");
    }
    let before = super::with_controller_at(1, |c| c.flushes_completed()).unwrap_or(0);
    let lba = 60u64;
    let mut saved = [0u8; 512];
    if dev.read(lba, 1, &mut saved).is_err() {
        return TestResult::Fail("read failed");
    }
    let mut block = [0u8; 512];
    for (i, b) in block.iter_mut().enumerate() {
        *b = (i as u8) ^ 0x6D;
    }
    if dev.write_fua(lba, 1, &block).is_err() {
        return TestResult::Fail("FUA write failed");
    }
    if dev.flush().is_err() {
        return TestResult::Fail("flush failed");
    }
    let after = super::with_controller_at(1, |c| c.flushes_completed()).unwrap_or(0);
    if vwc && after != before + 1 {
        return TestResult::Fail("VWC controller: flush did not issue and complete a Flush");
    }
    if !vwc && after != before {
        return TestResult::Fail("write-through controller: flush must not send a command");
    }
    let mut back = [0u8; 512];
    let ok = dev.read(lba, 1, &mut back).is_ok() && back == block;
    let _ = dev.write(lba, 1, &saved);
    if !ok {
        return TestResult::Fail("FUA write did not read back");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_flush_qemu);

/// Real CC.SHN on nvme1: shutdown completes (CSTS.SHST = complete), the
/// controller then refuses I/O, and a fresh bring-up restores it.
fn smoke_nvme_shutdown_qemu() -> TestResult {
    use narf_bus::{bootstrap_registry_authority, claim_device_cap};
    if super::controller_count() < 2 {
        return TestResult::Skip("needs the kernel-test NVMe controllers");
    }
    let Some(Some(dev)) = super::with_controller_at(1, |c| c.bus_device()) else {
        return TestResult::Fail("nvme1 has no bus device");
    };
    let authority = bootstrap_registry_authority();
    let Ok((_h, cap)) = claim_device_cap(&authority, dev.addr) else {
        return TestResult::Fail("claim_device_cap failed");
    };
    let mut ctrl = super::Controller::from_device(dev);
    if ctrl.bring_up(&cap).is_err() || ctrl.create_io_queue().is_err() {
        return TestResult::Fail("bring-up failed");
    }
    let vwc = ctrl.has_volatile_write_cache();
    let report = ctrl.shutdown();
    let mut buf_ok = true;
    if let Ok(buf) = narf_io::alloc_coherent(4096, narf_lib::id::DomainId::DRIVER_1) {
        buf_ok = ctrl.read_lba(0, 1, &buf) == Err(super::NvmeError::ControllerDead);
        // Keep the page: the controller is shut down, but never hand DMA
        // memory back on a path that did not disable the controller.
        core::mem::forget(buf);
    }
    let result = match report {
        Some(r) if r.shutdown == ShutdownOutcome::Complete => {
            if vwc && (r.flushes.is_empty() || r.flushes.iter().any(|(_, x)| x.is_err())) {
                TestResult::Fail("shutdown did not flush the namespaces first")
            } else if !buf_ok {
                TestResult::Fail("a shut-down controller accepted I/O")
            } else {
                TestResult::Pass
            }
        }
        Some(_) => TestResult::Fail("CSTS.SHST never reported shutdown complete"),
        None => TestResult::Fail("shutdown on a brought-up controller returned None"),
    };
    // The live slot still points at its own (now reset) queues: reinstall.
    let mut fresh = super::Controller::from_device(dev);
    if fresh.bring_up(&cap).is_err() || fresh.create_io_queue().is_err() {
        return TestResult::Fail("re-bring-up after shutdown failed");
    }
    super::install_controller(fresh);
    // Leak the shut-down stack controller: its queues stay valid forever.
    core::mem::forget(ctrl);
    result
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_shutdown_qemu);

/// Bring `nvme1` back after a test shut it down: a fresh controller,
/// installed in place (the old slot is leaked, as `install_controller` does).
fn reinstall_nvme1() -> Result<(), &'static str> {
    use narf_bus::{bootstrap_registry_authority, claim_device_cap};
    let Some(Some(dev)) = super::with_controller_at(1, |c| c.bus_device()) else {
        return Err("nvme1 has no bus device");
    };
    let authority = bootstrap_registry_authority();
    let Ok((_h, cap)) = claim_device_cap(&authority, dev.addr) else {
        return Err("claim_device_cap failed");
    };
    let mut fresh = super::Controller::from_device(dev);
    if fresh.bring_up(&cap).is_err() || fresh.create_io_queue().is_err() {
        return Err("re-bring-up after shutdown failed");
    }
    super::install_controller(fresh);
    Ok(())
}

/// The final shutdown WAITS for the in-flight command: with nvme1's request
/// gate held (a command mid-flight), shutdown keeps polling, and once the
/// holder releases it the controller is flushed and sent CC.SHN normally —
/// not skipped, as the old 2-second "busy, shutdown skipped" path did.
fn smoke_nvme_shutdown_waits_for_in_flight_io() -> TestResult {
    if super::controller_count() < 2 {
        return TestResult::Skip("needs the kernel-test NVMe controllers");
    }
    let Some(slot) = super::slot_of(1) else {
        return TestResult::Fail("nvme1 slot missing");
    };
    let vwc = super::with_controller_at(1, |c| c.has_volatile_write_cache()).unwrap_or(false);
    // "In flight": hold the gate the way an I/O path does.
    if !super::hold_gate_for_test(slot) {
        return TestResult::Fail("the gate was already held");
    }
    let mut polls = 0u32;
    let outcome = super::shutdown_slot(
        slot,
        super::SHUTDOWN_DRAIN_TIMEOUT_MS,
        &mut |cond, _budget| {
            loop {
                if cond() {
                    return true;
                }
                polls += 1;
                // The command completes after a few polls.
                if polls == 3 {
                    slot.req_gate
                        .store(false, core::sync::atomic::Ordering::Release);
                }
                if polls > 100 {
                    return false;
                }
            }
        },
    );
    let result = match &outcome {
        super::SlotShutdown::Normal(r) if r.shutdown == ShutdownOutcome::Complete => {
            if vwc && (r.flushes.is_empty() || r.flushes.iter().any(|(_, x)| x.is_err())) {
                TestResult::Fail("drained shutdown did not flush every namespace")
            } else if polls < 3 {
                TestResult::Fail("shutdown did not wait for the gate holder")
            } else {
                TestResult::Pass
            }
        }
        _ => TestResult::Fail("drained shutdown must be a normal Flush + CC.SHN"),
    };
    if let Err(e) = reinstall_nvme1() {
        return TestResult::Fail(e);
    }
    result
}
kernel_test_in!(
    "drivers/nvme/flush",
    smoke_nvme_shutdown_waits_for_in_flight_io
);

/// A command that never completes within the drain budget does not make the
/// shutdown skip the controller: CC.SHN is still written (no Flush can be
/// queued while the gate is held) and the outcome says so.
fn smoke_nvme_shutdown_forces_shn_when_never_drained() -> TestResult {
    if super::controller_count() < 2 {
        return TestResult::Skip("needs the kernel-test NVMe controllers");
    }
    let Some(slot) = super::slot_of(1) else {
        return TestResult::Fail("nvme1 slot missing");
    };
    let guard = super::acquire(slot);
    let outcome = super::shutdown_slot(slot, 50, &mut |cond, ms| (0..ms).any(|_| cond()));
    drop(guard);
    let result = match outcome {
        super::SlotShutdown::Forced(ShutdownOutcome::Complete) => TestResult::Pass,
        super::SlotShutdown::Forced(_) => TestResult::Fail("forced CC.SHN did not complete"),
        _ => TestResult::Fail("a never-drained controller must get the forced CC.SHN"),
    };
    if let Err(e) = reinstall_nvme1() {
        return TestResult::Fail(e);
    }
    result
}
kernel_test_in!(
    "drivers/nvme/flush",
    smoke_nvme_shutdown_forces_shn_when_never_drained
);

/// An `NvmePm` for nvme1 carrying a freshly claimed device cap — the
/// shape `probe` registers at boot (instance + the function's
/// `BusDeviceCap`), rebuilt here because the boot registration lives in
/// the device-PM registry, not in a handle the smokes can reach.
fn nvme1_pm() -> Option<super::NvmePm> {
    use narf_bus::{bootstrap_registry_authority, claim_device_cap};
    let dev = super::with_controller_at(1, |c| c.bus_device())??;
    let authority = bootstrap_registry_authority();
    let (_h, cap) = claim_device_cap(&authority, dev.addr).ok()?;
    Some(super::NvmePm {
        instance: 1,
        device: dev,
        cap,
    })
}

/// System suspend/resume round-trip on QEMU's nvme1 (#926, replacing
/// `smoke_nvme_suspend_is_refused`): suspend quiesces and tears the
/// controller down — I/O of a caller that cannot sleep, as this one, is
/// refused while it is down, not served by stale queues — resume
/// re-initialises it, and the first command afterwards lands: the block
/// written and flushed before suspend reads back intact on the rebuilt
/// queues, and the datapath (write + Flush) is fully alive again. A
/// rollback resume is a no-op, and a second full cycle works.
fn smoke_nvme_suspend_resume_qemu() -> TestResult {
    use narf_power::device_pm::DevicePmOps;
    if super::controller_count() < 2 {
        return TestResult::Skip("needs the kernel-test NVMe controllers");
    }
    let Some(pm) = nvme1_pm() else {
        return TestResult::Fail("could not claim nvme1's device cap");
    };
    let Some(dev) = narf_block::find_block_device("nvme1n1") else {
        return TestResult::Fail("nvme1n1 not registered");
    };
    // Seed a known block and flush it durable before suspending.
    let lba = 60u64;
    let mut saved = [0u8; 512];
    if dev.read(lba, 1, &mut saved).is_err() {
        return TestResult::Fail("pre-suspend read failed");
    }
    let mut block = [0u8; 512];
    for (i, b) in block.iter_mut().enumerate() {
        *b = (i as u8) ^ 0xA5;
    }
    if dev.write(lba, 1, &block).is_err() || dev.flush().is_err() {
        return TestResult::Fail("pre-suspend write/flush failed");
    }
    if pm.suspend().is_err() {
        return TestResult::Fail("NVMe suspend failed on a healthy controller");
    }
    // While suspended: the state is marked, and I/O is refused.
    let marked = super::with_controller_at(1, |c| c.is_suspended() && c.is_dead());
    let mut probe = [0u8; 512];
    let refused = dev.read(lba, 1, &mut probe).is_err();
    let resume = pm.resume();
    if marked != Some(true) {
        let _ = dev.write(lba, 1, &saved);
        return TestResult::Fail("controller not marked suspended after suspend");
    }
    if !refused {
        let _ = dev.write(lba, 1, &saved);
        return TestResult::Fail("a suspended controller served I/O");
    }
    if resume.is_err() {
        return TestResult::Fail("NVMe resume failed");
    }
    // The first post-resume command lands: the pre-suspend block reads
    // back intact on the rebuilt queues.
    let mut back = [0u8; 512];
    let landed = dev.read(lba, 1, &mut back).is_ok() && back == block;
    // And the datapath is fully alive again: write + flush + read back.
    for (i, b) in block.iter_mut().enumerate() {
        *b = (i as u8) ^ 0x3C;
    }
    let alive = dev.write(lba, 1, &block).is_ok()
        && dev.flush().is_ok()
        && dev.read(lba, 1, &mut back).is_ok()
        && back == block;
    let _ = dev.write(lba, 1, &saved);
    if !landed {
        return TestResult::Fail("first post-resume read did not return the pre-suspend block");
    }
    if !alive {
        return TestResult::Fail("datapath did not come back after resume");
    }
    // A rollback resume (not suspended) is a no-op success, and
    // suspend is not a one-shot: a second full cycle works.
    if pm.resume().is_err() {
        return TestResult::Fail("resume while not suspended must be a no-op");
    }
    if pm.suspend().is_err() || pm.resume().is_err() {
        return TestResult::Fail("second suspend/resume cycle failed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_suspend_resume_qemu);

/// Counts its wakes.
struct WakeCount(core::sync::atomic::AtomicUsize);

impl alloc::task::Wake for WakeCount {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.0.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
}

/// A read of block 0 of nvme1n1, on the queue the filesystems use.
fn nvme1_read(
    cap: &narf_capabilities::Cap<narf_io::DmaBuffer, narf_capabilities::Read>,
) -> narf_block::BoxedCompletion {
    use narf_block::BlockQueue;
    let queue = super::req::NvmeQueue {
        instance: 1,
        nsid: 1,
    };
    queue.submit(narf_block::BlockRequest {
        op: narf_block::BlockOp::Read,
        lba: 0,
        blocks: 1,
        buffer: *cap,
        qos: narf_block::QosHint::Latency,
        user_tag: 0,
    })
}

/// Whether one poll leaves `fut` waiting.
fn is_pending<F: core::future::Future + ?Sized>(
    fut: core::pin::Pin<&mut F>,
    cx: &mut core::task::Context<'_>,
) -> bool {
    fut.poll(cx).is_pending()
}

/// `nvme_quiesce_io_queues` .. `nvme_unquiesce_io_queues`: a request that
/// comes while the controller is suspended waits, asleep, and is served after
/// the resume. One by the task that runs the transition fails at once, since
/// the resume waits for that task. When the resume fails the waiting request
/// fails too, and a later resume that works serves I/O again.
fn smoke_nvme_requests_wait_for_the_resume() -> TestResult {
    use core::sync::atomic::Ordering::SeqCst;
    use core::task::{Context, Waker};
    use narf_block::BlockQueue;
    use narf_power::device_pm::{DevicePmOps, TransitionTask};
    if super::controller_count() < 2 {
        return TestResult::Skip("needs the kernel-test NVMe controllers");
    }
    let (Some(pm), Some(slot)) = (nvme1_pm(), super::slot_of(1)) else {
        return TestResult::Fail("nvme1 is not there");
    };
    let Ok(buffer) = narf_io::alloc_coherent(4096, narf_lib::id::DomainId::DRIVER_1) else {
        return TestResult::Fail("alloc_coherent failed");
    };
    let owner = narf_io::register_with_cap(buffer);
    let Ok(cap) = owner.derive::<narf_capabilities::Read>() else {
        narf_io::unregister(owner);
        return TestResult::Fail("could not derive a buffer cap");
    };
    let queue = super::req::NvmeQueue {
        instance: 1,
        nsid: 1,
    };
    let wakes = alloc::sync::Arc::new(WakeCount(core::sync::atomic::AtomicUsize::new(0)));
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let limits = queue.limits();

    if pm.suspend().is_err() {
        narf_io::unregister(owner);
        return TestResult::Fail("NVMe suspend failed on a healthy controller");
    }
    // Nothing returns before the last resume below.
    let same_limits = queue.limits() == limits;
    let mut lost = nvme1_read(&cap);
    let mut kept = nvme1_read(&cap);
    let lost_waits = is_pending(lost.as_mut(), &mut cx);
    let mut own = nvme1_read(&cap);
    let transition = TransitionTask::enter();
    let refused = poll_ready(own.as_mut()).map(|c| c.result.is_err());
    drop(transition);
    let asleep = wakes.0.load(SeqCst) == 0;
    // A resume that never gets the gate fails.
    let failed = super::resume_slot(slot, &pm.cap, 1, &mut |_, _| false);
    let woken_to_fail = wakes.0.swap(0, SeqCst) == 1;
    let lost = poll_ready(lost.as_mut()).map(|c| c.result.is_err());
    // The next suspend finds it suspended still, and nothing to resume it is
    // promised: requests go on failing.
    let again = pm.suspend();
    let fails = poll_ready(kept.as_mut()).map(|c| c.result.is_err());
    let resumed = pm.resume();

    // Once more, with a resume that works.
    let suspended = pm.suspend();
    let mut kept = nvme1_read(&cap);
    let kept_waits = is_pending(kept.as_mut(), &mut cx);
    let resumed_again = pm.resume();
    let woken = wakes.0.load(SeqCst) == 1;
    // Its command ends by an interrupt or by its own timeout.
    let served = kept_waits
        && suspended.is_ok()
        && resumed_again.is_ok()
        && narf_scheduler::block_on(kept).result.is_ok();
    narf_io::unregister(owner);

    if !same_limits {
        return TestResult::Fail("the queue's limits changed with the suspend");
    }
    if !lost_waits || !asleep {
        return TestResult::Fail("a request to a suspended controller must wait for its resume");
    }
    if refused != Some(true) {
        return TestResult::Fail("the transition's own request must fail, not wait");
    }
    if failed != super::SlotResume::Busy || !woken_to_fail || lost != Some(true) {
        return TestResult::Fail("a failed resume must fail the requests that waited for it");
    }
    if again.is_err() || fails != Some(true) || resumed.is_err() {
        return TestResult::Fail("a controller that did not resume must fail requests");
    }
    if !woken || !served {
        return TestResult::Fail("a waiting request must be served after the resume");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/flush",
    smoke_nvme_requests_wait_for_the_resume
);

/// A resume that finds another controller in the slot fails, and withdraws
/// the slot with its disk, its partitions and its device nodes: nothing of
/// the old disk is left that a re-probe under the same instance could turn
/// into a name for the new one. The re-probe then brings the disk back.
fn smoke_nvme_resume_withdraws_a_foreign_controller() -> TestResult {
    use narf_bus::{bootstrap_registry_authority, claim_device_cap};
    use narf_power::device_pm::DevicePmOps;
    if super::controller_count() < 2 {
        return TestResult::Skip("needs the kernel-test NVMe controllers");
    }
    let (Some(pm), Some(slot)) = (nvme1_pm(), super::slot_of(1)) else {
        return TestResult::Fail("nvme1 is not there");
    };
    let Some(Some(dev)) = super::with_controller_at(1, |c| c.bus_device()) else {
        return TestResult::Fail("nvme1 has no bus device");
    };
    if narf_block::find_block_device("nvme1n1").is_none() {
        return TestResult::Fail("nvme1n1 not registered");
    }
    if pm.suspend().is_err() {
        return TestResult::Fail("NVMe suspend failed on a healthy controller");
    }
    // The controller that answers has another serial than the one suspended.
    let changed = super::controller_at(1)
        .and_then(|mut ctrl| {
            let snapshot = ctrl.suspend_snapshot.as_mut()?;
            snapshot.identify.sn[0] ^= 1;
            Some(())
        })
        .is_some();
    let refused = pm.resume().is_err();
    let removed = slot.removed.load(core::sync::atomic::Ordering::Acquire);
    let left = narf_block::block_devices()
        .iter()
        .any(|entry| entry.name.starts_with("nvme1n"));
    let mut sector = [0u8; 512];
    let block = super::NvmeNamespaceBlock::new(1, 1);
    let read = narf_block::BlockDeviceSync::read(&block, 0, 1, &mut sector);

    // Bring it back before any verdict: later tests use the disk.
    let authority = bootstrap_registry_authority();
    let Ok((_h, cap)) = claim_device_cap(&authority, dev.addr) else {
        return TestResult::Fail("claim_device_cap(nvme1) failed after the resume");
    };
    if super::probe(dev, cap).is_err() {
        return TestResult::Fail("re-probe of nvme1 failed");
    }
    if !changed || !refused || !removed {
        return TestResult::Fail("a foreign controller must fail the resume and lose the slot");
    }
    if left || read != Err(narf_block::BlockIoError::DeviceRemoved) {
        return TestResult::Fail("the old disk is still published after a foreign resume");
    }
    match narf_block::find_block_device("nvme1n1") {
        Some(disk) if disk.read(0, 1, &mut sector).is_ok() => TestResult::Pass,
        _ => TestResult::Fail("nvme1n1 not back after the re-probe"),
    }
}
kernel_test_in!(
    "drivers/nvme/flush",
    smoke_nvme_resume_withdraws_a_foreign_controller
);

/// Suspend drains the in-flight command before quiescing: with nvme1's
/// request gate held (a command mid-flight), a wait that never sees
/// the gate free reports Busy and touches nothing; a wait that sees it
/// released after a few polls suspends normally (Flush + CC.SHN), and
/// resume rebuilds the controller.
fn smoke_nvme_suspend_drains_in_flight_io() -> TestResult {
    if super::controller_count() < 2 {
        return TestResult::Skip("needs the kernel-test NVMe controllers");
    }
    let Some(pm) = nvme1_pm() else {
        return TestResult::Fail("could not claim nvme1's device cap");
    };
    let Some(slot) = super::slot_of(1) else {
        return TestResult::Fail("nvme1 slot missing");
    };
    let vwc = super::with_controller_at(1, |c| c.has_volatile_write_cache()).unwrap_or(false);
    let flushes_before = super::with_controller_at(1, |c| c.flushes_completed()).unwrap_or(0);
    // "In flight": hold the gate the way an I/O path does.
    if !super::hold_gate_for_test(slot) {
        return TestResult::Fail("the gate was already held");
    }
    // A wait that never observes the gate free: Busy, nothing touched.
    let busy = super::suspend_slot(slot, &pm.cap, None, 50, &mut |cond, ms| {
        (0..ms).any(|_| cond())
    });
    if busy != super::SlotSuspend::Busy {
        slot.req_gate
            .store(false, core::sync::atomic::Ordering::Release);
        return TestResult::Fail("a never-drained suspend must report Busy");
    }
    // Inspect the controller directly, NOT through
    // `with_controller_at`: that helper acquires the gate by spinning
    // on it, and this fixture is itself the gate holder (the forgotten
    // `acquire` above) — the helper would spin forever on a hold this
    // fixture only releases in its failure arms or in the second
    // suspend's model wait, wedging the run.
    // SAFETY: `req_gate` is held by this fixture (the forgotten
    // `acquire` guard), so no other reference into the cell can exist
    // — the same argument `ControllerGuard::deref` makes.
    let untouched = {
        // SAFETY: this fixture holds `req_gate` (the forgotten
        // `acquire` guard above), so no other reference into the
        // cell can exist — the argument in the note above this
        // block.
        let c = unsafe { &*slot.ctrl.get() };
        c.is_ready() && !c.is_suspended()
    };
    if !untouched {
        slot.req_gate
            .store(false, core::sync::atomic::Ordering::Release);
        return TestResult::Fail("a Busy suspend touched the controller");
    }
    // A wait whose holder releases after a few polls: suspend proceeds.
    let mut polls = 0u32;
    let outcome = super::suspend_slot(
        slot,
        &pm.cap,
        None,
        super::SHUTDOWN_DRAIN_TIMEOUT_MS,
        &mut |cond, _budget| {
            loop {
                if cond() {
                    return true;
                }
                polls += 1;
                // The command completes after a few polls.
                if polls == 3 {
                    slot.req_gate
                        .store(false, core::sync::atomic::Ordering::Release);
                }
                if polls > 100 {
                    return false;
                }
            }
        },
    );
    let result = match &outcome {
        super::SlotSuspend::Suspended(ShutdownOutcome::Complete) => {
            let flushes_after =
                super::with_controller_at(1, |c| c.flushes_completed()).unwrap_or(0);
            if polls < 3 {
                TestResult::Fail("suspend did not wait for the gate holder")
            } else if vwc && flushes_after <= flushes_before {
                TestResult::Fail("drained suspend did not flush")
            } else {
                TestResult::Pass
            }
        }
        _ => TestResult::Fail("drained suspend must quiesce with Flush + CC.SHN"),
    };
    // Whatever the outcome the slot is suspended now: resume it and
    // require the controller back before any later smoke runs.
    let resumed = super::resume_slot(
        slot,
        &pm.cap,
        super::SHUTDOWN_DRAIN_TIMEOUT_MS,
        &mut |cond, ms| (0..ms).any(|_| cond()),
    );
    if resumed != super::SlotResume::Resumed {
        return TestResult::Fail("resume after drained suspend failed");
    }
    result
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_suspend_drains_in_flight_io);

/// A controller that may stay on for the sleep takes its lowest power state,
/// and the saved PCI state then keeps the bus from the function. One without
/// such a state, or that refuses it, is shut down, and the function is the
/// bus's. Either way it serves I/O after the resume.
fn smoke_nvme_host_managed_sleep() -> TestResult {
    if super::controller_count() < 2 {
        return TestResult::Skip("needs the kernel-test NVMe controllers");
    }
    let (Some(pm), Some(slot)) = (nvme1_pm(), super::slot_of(1)) else {
        return TestResult::Fail("nvme1 is not there");
    };
    let Some(pci) = narf_power::pci_pm::PciDevPm::find(&pm.device) else {
        return TestResult::Skip("nvme1 has no PCI PM state");
    };
    pci.pci_forget_saved_state();
    let Some(npss) = super::with_controller_at(1, |c| c.npss) else {
        return TestResult::Fail("nvme1 is not there");
    };
    let mut wait = |cond: &mut dyn FnMut() -> bool, ms| {
        narf_scheduler::responsive_spin_until(cond, narf_time::Deadline::after_ms(ms))
    };
    let outcome = super::suspend_slot(
        slot,
        &pm.cap,
        Some(&pci),
        super::SHUTDOWN_DRAIN_TIMEOUT_MS,
        &mut wait,
    );
    let kept = pci.state_saved();
    pci.pci_forget_saved_state();
    let resumed = super::resume_slot(slot, &pm.cap, super::SHUTDOWN_DRAIN_TIMEOUT_MS, &mut wait);
    let expected = match outcome {
        super::SlotSuspend::LowPower => kept && npss != 0,
        super::SlotSuspend::Suspended(ShutdownOutcome::Complete) => !kept,
        _ => return TestResult::Fail("the suspend failed on a healthy controller"),
    };
    if resumed != super::SlotResume::Resumed {
        return TestResult::Fail("the resume failed");
    }
    if !expected {
        return TestResult::Fail("the saved PCI state must say who has the function's power");
    }
    let mut sector = [0u8; 512];
    match narf_block::find_block_device("nvme1n1") {
        Some(disk) if disk.read(0, 1, &mut sector).is_ok() => TestResult::Pass,
        _ => TestResult::Fail("nvme1n1 does not read after the resume"),
    }
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_host_managed_sleep);

/// The resume identity re-check, model side: the rebuilt controller
/// must be the one that was suspended. A serial, model or
/// namespace-count change — or any change to the registered namespace
/// set — fails the match; a firmware-revision change alone does not
/// (it names no data).
fn smoke_nvme_suspend_identity_match() -> TestResult {
    let mut sn = [b' '; 20];
    sn[..12].copy_from_slice(b"SN1234567890");
    let mut mn = [b' '; 40];
    mn[..7].copy_from_slice(b"Model X");
    let mut fr = [b' '; 8];
    fr[..3].copy_from_slice(b"1.0");
    let id = super::IdentifyController {
        vid: 0x15B7,
        ssvid: 0,
        sn,
        mn,
        fr,
        mdts: 0,
        cntlid: 0,
        ver: 0x0001_0400,
        nn: 1,
        rtd3e: 0,
        vwc: 1,
        oncs: 0,
        lpa: 0,
        aerl: 3,
        cntrltype: 1,
        subnqn: [0; 256],
    };
    let ns = super::ns::NamespaceInfo {
        nsid: 1,
        lba_bytes: 512,
        nsze: 1_000_000,
        usable: true,
        ids: super::ns::NsIds {
            eui64: Some([1, 2, 3, 4, 5, 6, 7, 8]),
            nguid: None,
            uuid: None,
            csi: None,
        },
    };
    let snap = super::SuspendSnapshot {
        identify: id,
        namespaces: alloc::vec![ns],
    };
    if !super::suspend_identity_matches(&snap, &id, &[ns]) {
        return TestResult::Fail("the identical controller must match its snapshot");
    }
    let mut other = id;
    other.sn[0] = b'X';
    if super::suspend_identity_matches(&snap, &other, &[ns]) {
        return TestResult::Fail("a serial change must fail the identity check");
    }
    let mut other = id;
    other.nn = 2;
    if super::suspend_identity_matches(&snap, &other, &[ns]) {
        return TestResult::Fail("a namespace-count change must fail the identity check");
    }
    let mut resized = ns;
    resized.nsze += 1;
    if super::suspend_identity_matches(&snap, &id, &[resized]) {
        return TestResult::Fail("a namespace size change must fail the identity check");
    }
    if super::suspend_identity_matches(&snap, &id, &[]) {
        return TestResult::Fail("a shrunk namespace set must fail the identity check");
    }
    let mut updated = id;
    updated.fr[0] = b'2';
    if !super::suspend_identity_matches(&snap, &updated, &[ns]) {
        return TestResult::Fail("a firmware-revision change alone must still match");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_suspend_identity_match);

/// `NVME_IOCTL_IO_CMD` / `NVME_IOCTL_IO64_CMD` are refused (EOPNOTSUPP at
/// the syscall layer) without reading the command or touching the
/// controller: they used to be run on the ADMIN queue, where an I/O opcode
/// names a different command (Write 0x01 = Create I/O SQ).
fn smoke_nvme_io_passthrough_refused() -> TestResult {
    use narf_filesystem::{FileOps, FsError, IoctlContext};
    struct CountCtx {
        reads: core::sync::atomic::AtomicUsize,
    }
    impl IoctlContext for CountCtx {
        fn read(&self, _address: u64, destination: &mut [u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            self.reads
                .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
            destination.fill(0);
            Ok(())
        }
        fn write(&self, _address: u64, _source: &[u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            Ok(())
        }
        fn nonblocking(&self) -> bool {
            false
        }
    }
    let ctx = CountCtx {
        reads: core::sync::atomic::AtomicUsize::new(0),
    };
    let dev = super::chardev::NvmeCharDev::new(1);
    for cmd in [
        super::chardev::NVME_IOCTL_IO_CMD,
        super::chardev::NVME_IOCTL_IO64_CMD,
    ] {
        let mut fut = dev.ioctl_user(cmd, 0x1000, &ctx);
        let r = poll_ready(fut.as_mut());
        if !matches!(r, Some(Err(FsError::Unsupported))) {
            return TestResult::Fail("I/O passthrough must be refused");
        }
    }
    if ctx.reads.load(core::sync::atomic::Ordering::Acquire) != 0 {
        return TestResult::Fail("a refused I/O passthrough must not read the command");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_io_passthrough_refused);

/// `NVME_IOCTL_RESET` / `NVME_IOCTL_RESCAN` (#3752) are routed to
/// the reset/rescan paths — on a nonexistent instance they fail
/// with an I/O error, not EOPNOTSUPP — while
/// `NVME_IOCTL_SUBSYS_RESET` stays refused (PCIe has no fabrics
/// subsystem). Numbers pinned to `uapi/linux/nvme_ioctl.h`.
fn smoke_nvme_reset_rescan_ioctls() -> TestResult {
    use narf_filesystem::{FileOps, FsError, IoctlContext};
    struct NullCtx;
    impl IoctlContext for NullCtx {
        fn read(&self, _address: u64, destination: &mut [u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            destination.fill(0);
            Ok(())
        }
        fn write(&self, _address: u64, _source: &[u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            Ok(())
        }
        fn nonblocking(&self) -> bool {
            false
        }
        fn capable(&self, _cap: u32) -> bool {
            true
        }
    }
    if super::chardev::NVME_IOCTL_RESET != 0x0000_4E44
        || super::chardev::NVME_IOCTL_SUBSYS_RESET != 0x0000_4E45
        || super::chardev::NVME_IOCTL_RESCAN != 0x0000_4E46
    {
        return TestResult::Fail("reset/rescan ioctl numbers differ from nvme_ioctl.h");
    }
    // Instance 250 is never installed in the harness, so the
    // routed paths fail without touching real hardware.
    let dev = super::chardev::NvmeCharDev::new(250);
    for cmd in [
        super::chardev::NVME_IOCTL_RESET,
        super::chardev::NVME_IOCTL_RESCAN,
    ] {
        let mut fut = dev.ioctl_user(cmd, 0, &NullCtx);
        if !matches!(poll_ready(fut.as_mut()), Some(Err(FsError::Io(_)))) {
            return TestResult::Fail("RESET/RESCAN must route, not refuse as unsupported");
        }
    }
    let mut fut = dev.ioctl_user(super::chardev::NVME_IOCTL_SUBSYS_RESET, 0, &NullCtx);
    if !matches!(poll_ready(fut.as_mut()), Some(Err(FsError::Unsupported))) {
        return TestResult::Fail("SUBSYS_RESET must stay refused on PCIe");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_reset_rescan_ioctls);

fn poll_ready<F: core::future::Future + ?Sized>(
    mut fut: core::pin::Pin<&mut F>,
) -> Option<F::Output> {
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    fn raw() -> RawWaker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            raw()
        }
        unsafe fn noop(_: *const ()) {}
        const VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        RawWaker::new(core::ptr::null(), &VT)
    }
    // SAFETY: every vtable entry is a no-op that never reads the data pointer.
    let waker = unsafe { Waker::from_raw(raw()) };
    let mut cx = Context::from_waker(&waker);
    for _ in 0..16 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return Some(v);
        }
    }
    None
}

/// Namespace handle: `NVME_IOCTL_ID` returns the nsid, SUBMIT_IO /
/// IO_CMD numbers pinned to `nvme_ioctl.h`, and IO_CMD on a nonexistent
/// instance routes to the I/O-queue path (NoDevice), not Unsupported.
fn smoke_nvme_ns_handle_ioctls() -> TestResult {
    use narf_filesystem::FsError;
    if super::chardev::NVME_IOCTL_SUBMIT_IO != 0x4030_4E42
        || super::chardev::NVME_IOCTL_ID != 0x0000_4E40
    {
        return TestResult::Fail("ns ioctl numbers differ from nvme_ioctl.h");
    }
    let dev = super::chardev::NvmeNsCharDev::new(250, 7);
    // A Flush of namespace 7.
    let caller = Caller::passthru(0x00, 0, 0).admin();
    if !matches!(
        caller.call(&dev, super::chardev::NVME_IOCTL_ID),
        Some(Ok(7))
    ) {
        return TestResult::Fail("NVME_IOCTL_ID must return the nsid");
    }
    if !matches!(
        caller.call(&dev, super::chardev::NVME_IOCTL_IO_CMD),
        Some(Err(FsError::NoDevice))
    ) {
        return TestResult::Fail("IO_CMD must route to I/O queue path");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_ns_handle_ioctls);

/// A caller of the passthrough ioctls: the command it passes, how its
/// descriptor is open, and whether it has `CAP_SYS_ADMIN`.
struct Caller {
    command: [u8; 80],
    writable: bool,
    admin: bool,
}

impl Caller {
    /// `struct nvme_passthru_cmd` / `nvme_passthru_cmd64` with a buffer of
    /// `data_len` bytes, or none for 0.
    fn passthru(opcode: u8, cdw10: u32, data_len: u32) -> Self {
        let mut command = [0u8; 80];
        command[0] = opcode;
        command[4..8].copy_from_slice(&7u32.to_le_bytes());
        if data_len != 0 {
            command[24..32].copy_from_slice(&0x10_0000u64.to_le_bytes());
        }
        command[36..40].copy_from_slice(&data_len.to_le_bytes());
        command[40..44].copy_from_slice(&cdw10.to_le_bytes());
        Self {
            command,
            writable: false,
            admin: false,
        }
    }

    /// `struct nvme_user_io` for one block.
    fn user_io(opcode: u8) -> Self {
        let mut command = [0u8; 80];
        command[0] = opcode;
        command[16..24].copy_from_slice(&0x10_0000u64.to_le_bytes());
        Self {
            command,
            writable: false,
            admin: false,
        }
    }

    fn writable(mut self) -> Self {
        self.writable = true;
        self
    }

    fn admin(mut self) -> Self {
        self.admin = true;
        self
    }

    fn call(
        &self,
        node: &dyn narf_filesystem::FileOps,
        cmd: u32,
    ) -> Option<Result<u64, narf_filesystem::FsError>> {
        let mut fut = node.ioctl_user(cmd, 0x1000, self);
        poll_ready(fut.as_mut())
    }
}

impl narf_filesystem::IoctlContext for Caller {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), narf_filesystem::FsError> {
        narf_lib::context::might_fault();
        destination.fill(0);
        if address == 0x1000 {
            let len = destination.len().min(self.command.len());
            destination[..len].copy_from_slice(&self.command[..len]);
        }
        Ok(())
    }
    fn write(&self, _address: u64, _source: &[u8]) -> Result<(), narf_filesystem::FsError> {
        narf_lib::context::might_fault();
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        false
    }
    fn writable(&self) -> bool {
        self.writable
    }
    fn capable(&self, cap: u32) -> bool {
        // CAP_SYS_ADMIN.
        cap == 21 && self.admin
    }
}

/// I/O passthrough on a namespace handle: a command the controller does not
/// list as supported needs `CAP_SYS_ADMIN` however the descriptor is open,
/// SUBMIT_IO included. With the capability a read-only descriptor will do,
/// which is how nvme-cli opens it. Instance 250 is never installed, so it
/// lists nothing, and a command that is let through ends in NoDevice.
fn smoke_nvme_ns_passthrough_needs_privilege() -> TestResult {
    use super::chardev::{NVME_IOCTL_IO64_CMD, NVME_IOCTL_IO_CMD, NVME_IOCTL_SUBMIT_IO};
    use narf_filesystem::FsError;
    let node = super::chardev::NvmeNsCharDev::new(250, 7);
    for cmd in [NVME_IOCTL_IO_CMD, NVME_IOCTL_IO64_CMD] {
        // Write, Read, Dataset Management, a vendor's.
        for opcode in [0x01, 0x02, 0x09, 0x80] {
            let caller = Caller::passthru(opcode, 0, 512);
            if !matches!(
                caller.call(&node, cmd),
                Some(Err(FsError::PermissionDenied))
            ) {
                return TestResult::Fail("I/O passthrough went ahead without the capability");
            }
            let caller = caller.writable();
            if !matches!(
                caller.call(&node, cmd),
                Some(Err(FsError::PermissionDenied))
            ) {
                return TestResult::Fail("a writable descriptor opened an unlisted command");
            }
            let caller = Caller::passthru(opcode, 0, 512).admin();
            if !matches!(caller.call(&node, cmd), Some(Err(FsError::NoDevice))) {
                return TestResult::Fail("CAP_SYS_ADMIN must open every I/O command");
            }
        }
    }
    let io = |caller: Caller| caller.call(&node, NVME_IOCTL_SUBMIT_IO);
    // Write, Read, Compare.
    for opcode in [0x01, 0x02, 0x05] {
        for caller in [Caller::user_io(opcode), Caller::user_io(opcode).writable()] {
            if !matches!(io(caller), Some(Err(FsError::PermissionDenied))) {
                return TestResult::Fail("SUBMIT_IO must follow the same rule as IO_CMD");
            }
        }
        if !matches!(
            io(Caller::user_io(opcode).admin()),
            Some(Err(FsError::NoDevice))
        ) {
            return TestResult::Fail("CAP_SYS_ADMIN must open SUBMIT_IO");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/flush",
    smoke_nvme_ns_passthrough_needs_privilege
);

/// Command flags, and on a namespace handle another namespace's id, are
/// invalid whoever asks, and before privilege is looked at.
fn smoke_nvme_passthrough_validates_command() -> TestResult {
    use super::chardev::{
        NVME_IOCTL_ADMIN64_CMD, NVME_IOCTL_ADMIN_CMD, NVME_IOCTL_IO64_CMD, NVME_IOCTL_IO_CMD,
        NVME_IOCTL_SUBMIT_IO,
    };
    use narf_filesystem::FsError;
    let ns = super::chardev::NvmeNsCharDev::new(250, 7);
    let ctrl = super::chardev::NvmeCharDev::new(250);
    let with = |mut caller: Caller, at: usize, byte: u8| {
        caller.command[at] = byte;
        caller
    };
    let invalid = |caller: Caller, node: &dyn narf_filesystem::FileOps, cmd: u32| {
        matches!(caller.call(node, cmd), Some(Err(FsError::InvalidData)))
            && matches!(
                caller.admin().call(node, cmd),
                Some(Err(FsError::InvalidData))
            )
    };
    for cmd in [NVME_IOCTL_IO_CMD, NVME_IOCTL_IO64_CMD] {
        if !invalid(with(Caller::passthru(0x02, 0, 512), 1, 0x40), &ns, cmd) {
            return TestResult::Fail("I/O passthrough took command flags");
        }
        for nsid in [0, 8] {
            if !invalid(with(Caller::passthru(0x02, 0, 512), 4, nsid), &ns, cmd) {
                return TestResult::Fail("a namespace handle took another namespace's id");
            }
        }
    }
    for cmd in [NVME_IOCTL_ADMIN_CMD, NVME_IOCTL_ADMIN64_CMD] {
        if !invalid(with(Caller::passthru(0x02, 0, 512), 1, 0x40), &ctrl, cmd) {
            return TestResult::Fail("admin passthrough took command flags");
        }
    }
    if !invalid(
        with(Caller::user_io(0x02), 1, 0x40),
        &ns,
        NVME_IOCTL_SUBMIT_IO,
    ) {
        return TestResult::Fail("SUBMIT_IO took command flags");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/flush",
    smoke_nvme_passthrough_validates_command
);

/// The controller handle: without `CAP_SYS_ADMIN` only the Identify pages
/// that describe a namespace or the controller, into a whole page, and
/// neither reset nor rescan. With it, every admin command but a Set Features
/// of what the driver manages itself.
fn smoke_nvme_ctrl_passthrough_needs_privilege() -> TestResult {
    use super::chardev::{
        NVME_IOCTL_ADMIN64_CMD, NVME_IOCTL_ADMIN_CMD, NVME_IOCTL_RESCAN, NVME_IOCTL_RESET,
        NVME_IOCTL_SUBSYS_RESET,
    };
    use narf_filesystem::FsError;
    let node = super::chardev::NvmeCharDev::new(250);
    for cmd in [NVME_IOCTL_ADMIN_CMD, NVME_IOCTL_ADMIN64_CMD] {
        // Get Log Page, Format NVM, a vendor's, Identify: active namespaces.
        for (opcode, cdw10) in [(0x02, 0x02), (0x80, 0), (0xc0, 0), (0x06, 0x02)] {
            let caller = Caller::passthru(opcode, cdw10, 4096).writable();
            if !matches!(
                caller.call(&node, cmd),
                Some(Err(FsError::PermissionDenied))
            ) {
                return TestResult::Fail("admin passthrough went ahead without the capability");
            }
            if !matches!(
                caller.admin().call(&node, cmd),
                Some(Err(FsError::NoDevice))
            ) {
                return TestResult::Fail("CAP_SYS_ADMIN must open every admin command");
            }
        }
        for cns in [0x00, 0x01, 0x05, 0x06, 0x08] {
            if !matches!(
                Caller::passthru(0x06, cns, 4096).call(&node, cmd),
                Some(Err(FsError::NoDevice))
            ) {
                return TestResult::Fail("Identify needs no capability");
            }
            for short in [0, 512] {
                if !matches!(
                    Caller::passthru(0x06, cns, short).call(&node, cmd),
                    Some(Err(FsError::InvalidData))
                ) {
                    return TestResult::Fail("Identify fills a whole page");
                }
            }
        }
        // Whatever the bits around the feature id (Save, reserved).
        for cdw10 in [0x07, 0x0c, 0x0d, 0x0f, 0x16, 0x8000_0007] {
            if !matches!(
                Caller::passthru(0x09, cdw10, 0).admin().call(&node, cmd),
                Some(Err(FsError::PermissionDenied))
            ) {
                return TestResult::Fail("a feature the driver manages was set");
            }
        }
        // Temperature Threshold; Get Features: Number of Queues.
        for (opcode, cdw10) in [(0x09, 0x04), (0x0a, 0x07)] {
            if !matches!(
                Caller::passthru(opcode, cdw10, 0).admin().call(&node, cmd),
                Some(Err(FsError::NoDevice))
            ) {
                return TestResult::Fail("other features need only the capability");
            }
        }
    }
    for cmd in [NVME_IOCTL_RESET, NVME_IOCTL_RESCAN, NVME_IOCTL_SUBSYS_RESET] {
        if !matches!(
            Caller::passthru(0, 0, 0).writable().call(&node, cmd),
            Some(Err(FsError::PermissionDenied))
        ) {
            return TestResult::Fail("reset and rescan need CAP_SYS_ADMIN");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvme/flush",
    smoke_nvme_ctrl_passthrough_needs_privilege
);

/// Which I/O commands are open without `CAP_SYS_ADMIN`, by the controller's
/// effects log and the descriptor, and how long their data are.
fn smoke_nvme_unprivileged_io_rules() -> TestResult {
    use super::chardev::{
        io_cmd_unprivileged as open, io_transfer_len as len, EFFECTS_CSUPP, EFFECTS_LBCC,
    };
    const CHANGES: u32 = EFFECTS_CSUPP | EFFECTS_LBCC;
    // Read and Verify, by any descriptor; Compare and Write by a writable one.
    if !open(0x02, EFFECTS_CSUPP, false) || !open(0x0c, EFFECTS_CSUPP, false) {
        return TestResult::Fail("a supported read command must be allowed");
    }
    for (opcode, effects) in [
        (0x01, CHANGES),
        (0x04, CHANGES),
        (0x05, EFFECTS_CSUPP),
        (0x08, CHANGES),
        (0x09, CHANGES),
        // Blocks change though the log does not say so.
        (0x01, EFFECTS_CSUPP),
    ] {
        if open(opcode, effects, false) || !open(opcode, effects, true) {
            return TestResult::Fail("a write command follows the descriptor's access mode");
        }
    }
    // Not listed; another effect (namespace capability change); fabrics and
    // vendor commands.
    if open(0x02, 0, true)
        || open(0x02, EFFECTS_CSUPP | 1 << 2, true)
        || open(0x7f, EFFECTS_CSUPP, true)
        || open(0x80, EFFECTS_CSUPP, true)
    {
        return TestResult::Fail("a command of unknown effect must need the capability");
    }
    // Scope bits and the UUID index say nothing against a command.
    if !open(0x02, EFFECTS_CSUPP | 1 << 19 | 1 << 20, false) {
        return TestResult::Fail("scope and UUID bits must not matter");
    }
    // CDW12's upper half is not part of the block count.
    if len(0x02, 0, 0xffff_0007, 512) != Some(4096)
        || len(0x01, 0, 0xffff, 4096) != Some(1 << 28)
        || len(0x05, 0, 0, 512) != Some(512)
        || len(0x00, 0, 5, 512) != Some(0)
        || len(0x08, 0, 5, 512) != Some(0)
        || len(0x09, 0xff, 0, 512) != Some(4096)
        || len(0x0e, u32::MAX, 0, 512) != Some(1 << 34)
        || len(0x19, 0, 0, 512).is_some()
    {
        return TestResult::Fail("transfer length wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvme/flush", smoke_nvme_unprivileged_io_rules);
