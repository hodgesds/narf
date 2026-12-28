// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device power-management participation for the native connection
//! manager.
//!
//! The CM registers one handler pair under `"usb4-native-cm"` when
//! it starts (see `runtime::start`). The handlers are state-checked:
//! they replaced an unconditional `Busy` veto that made system
//! suspend impossible for the rest of the boot once any native CM
//! had started (#1028), and they now drive tunnel suspend/replay
//! (#1035) through the latch in `tunnel.rs`.
//!
//! The handlers run on the boot CPU with interrupts gated and may
//! not schedule, sleep, or await config transactions — but
//! quiescing a tunnel *is* config transactions, performed by the
//! per-domain CM task. The handlers therefore only read and latch
//! state (bounded, await-free spinlock access, honouring the
//! `device_pm` contract); the CM task services the latch from its
//! own loop and does the async work. `Busy` carries its documented
//! retry-later meaning in this protocol: the first suspend attempt
//! with live tunnels latches the quiesce and is refused, the CM
//! drains the paths in the background, and the orchestrator's
//! retry proceeds once every domain is quiesced. The aborted
//! transition still ends with `complete` (below), which cancels a
//! latch the CM has not serviced by then and replays what it did
//! drain, so a refusal that is never retried strands nothing.
//!
//! Suspend contract, by CM state:
//!
//! - **No live tunnels** (CM idle, stopped, or exited after a clean
//!   teardown): `Ok`. Nothing the CM owns can be mid-transfer — the
//!   only in-flight work possible is a CM-driven control
//!   transaction, which surfaces to the CM as an ordinary transport
//!   error if a power transition interrupts it.
//! - **Live tunnels, not yet quiesced**: latch a quiesce request
//!   for each affected domain and return `Busy`. The CM task
//!   drains each path through the journaled teardown (hop drain
//!   before credit release) and records the tunnel's identity for
//!   replay.
//! - **Live tunnels recorded quiesced** (every domain's tunnels
//!   drained into the replay records): `Ok`. A later resume
//!   replays the records against the re-scanned topology.
//! - **Orphaned paths** (`tunnel::orphaned_path_domains()`
//!   non-empty): `Busy`. A CM exited with tunnel writes
//!   unrolled-back (a poisoned channel can prevent teardown), so
//!   its routers may still carry programmed paths with no owner
//!   able to roll them back. This refusal is earned by an actual
//!   failed teardown and scoped to the affected domain.
//! - **Replay failures outstanding**
//!   (`tunnel::replay_failures()` non-empty): `Busy`. A tunnel
//!   could not be restored on the last wake; suspending again
//!   would strand it further.
//! - **Live XDomain links** (`xdomain::live_link_count() > 0`):
//!   `Busy`, checked before any tunnel quiesce is latched (tunnels
//!   are not drained for a suspend the link will refuse anyway). A
//!   host-to-host link with a completed ThunderboltIP login holds
//!   fabric state; powering down would silently drop the peer's
//!   network link. An XDomain session's replay record is a
//!   re-login — after resume the engine re-reads the peer's
//!   properties (its generation rule treats the re-read as a fresh
//!   fetch) and logs in again, mirroring the reference CM's XDomain
//!   restore flow, so no extra journal state is needed beyond the
//!   peer registry this count reads.
//!
//! - **A CM task that has not parked** (`sleep.rs`): `Busy`. It may
//!   still use its controller, which the PCI bus is about to put into
//!   D3. The tasks park before the device phases, so this is one that
//!   had live tunnels then, or a controller that did not stop.
//!
//! Resume contract:
//!
//! - Latches a replay request for every domain holding quiesced
//!   tunnels. The CM task re-scans, then replays each record through
//!   the original activation path; a peer that vanished across the
//!   sleep is torn down, not replayed.
//! - Returns `DriverError` when replay failures are outstanding at
//!   call time, so a failed replay is named in the fan-out report;
//!   the same call re-queues the failed tunnels for one retry.
//! - Counts as a power transition, as every admitted suspend does
//!   ([`transitions`]): the CM compares each device's UID with the one
//!   it recorded before anything granted to that device applies again.
//!
//! Complete contract (`dev_pm_ops.complete`; Linux `nhi_complete` ->
//! `tb_domain_complete` -> `tb_complete`, run by `dpm_complete` at the
//! end of every transition, whatever its outcome):
//!
//! - The PM core resumes only devices whose suspend succeeded
//!   (`device_resume` checks `power.is_suspended`), so a refused
//!   suspend gets no resume. Its latch is unwound here instead: a
//!   suspend request that never reached a quiesce is cancelled, a
//!   domain the CM already drained is latched for replay, and failed
//!   replays are re-queued, exactly as the resume above does. After a
//!   resume it finds nothing left to do.

use core::sync::atomic::{AtomicU32, Ordering};
use narf_power::device_pm::DeviceSuspendError;

/// Admitted suspends and resumes so far; see [`transitions`].
static TRANSITIONS: AtomicU32 = AtomicU32::new(0);

/// How many times the CM has been let go to sleep or woken. While the
/// count stands still the links stayed powered and a detached device
/// raised an unplug event; once it moves, a device may have been
/// exchanged unseen (`topology::confirm_routers`).
pub(crate) fn transitions() -> u32 {
    TRANSITIONS.load(Ordering::Acquire)
}

/// Registration name in the device-PM registry. The fan-out report
/// attributes outcomes to this name; fixtures pin the literal.
pub(crate) const PM_NAME: &str = "usb4-native-cm";

/// Register the CM's suspend/resume handlers with the system
/// device-PM fan-out. Called from `runtime::start` once firmware
/// has granted native control and at least one NHI is present.
/// Registration is idempotent on the name (registry semantics) and
/// persists for the boot; the handlers are pure state reads and
/// latch writes, so a registration that outlives the CM task is
/// harmless — it reports `Ok` for as long as no paths are live,
/// orphaned, or awaiting replay.
pub(crate) fn register() {
    narf_power::device_pm::register_device_pm_ops(PM_NAME, alloc::sync::Arc::new(CmPm));
}

/// The CM's `dev_pm_ops` (`nhi_pm_ops` over `tb_cm_ops`).
#[derive(Debug)]
struct CmPm;

impl narf_power::device_pm::DevicePmOps for CmPm {
    fn suspend(&self) -> Result<(), DeviceSuspendError> {
        suspend()
    }
    fn resume(&self) -> Result<(), DeviceSuspendError> {
        resume()
    }
    /// `nhi_complete` -> `tb_complete`: see the module docs.
    fn complete(&self) {
        let _ = super::tunnel::pm_on_resume();
    }
}

fn suspend() -> Result<(), DeviceSuspendError> {
    if super::xdomain::live_link_count() > 0 {
        return Err(DeviceSuspendError::Busy);
    }
    super::tunnel::pm_on_suspend()?;
    if !super::sleep::all_parked() {
        return Err(DeviceSuspendError::Busy);
    }
    TRANSITIONS.fetch_add(1, Ordering::Release);
    Ok(())
}

fn resume() -> Result<(), DeviceSuspendError> {
    // Before the replay is latched, so the CM sees both.
    TRANSITIONS.fetch_add(1, Ordering::Release);
    super::tunnel::pm_on_resume()
}

#[cfg(feature = "kernel-test")]
#[path = "pm_tests.rs"]
mod tests;

/// Runtime-PM admission for the NHI: a logged-in XDomain peer or any live
/// tunnel vetoes suspend, wakeup must be armed first so a plug event is not
/// lost, and the idle threshold must actually have elapsed. System suspend
/// keeps its separate state-checked path.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TbRuntimePmInput {
    /// tunnels active.
    pub tunnels_active: u32,
    /// xdomain logged in.
    pub xdomain_logged_in: bool,
    /// wake armed.
    pub wake_armed: bool,
    /// idle ms.
    pub idle_ms: u64,
    /// threshold ms.
    pub threshold_ms: u64,
}

/// Outcome of the runtime-suspend admission decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TbRuntimePmDecision {
    /// Suspend.
    Suspend,
    /// DeferIdle.
    DeferIdle,
    /// RefuseTunnels.
    RefuseTunnels,
    /// RefuseXdomain.
    RefuseXdomain,
    /// RefuseNoWake.
    RefuseNoWake,
}

/// Decide the tb runtime pm outcome. Rules are ordered: the first matching
/// guard wins, so refusal and deferral states take precedence over the
/// admitting outcome.
#[allow(dead_code)]
pub fn decide_tb_runtime_pm(input: TbRuntimePmInput) -> TbRuntimePmDecision {
    if input.xdomain_logged_in {
        return TbRuntimePmDecision::RefuseXdomain;
    }
    if input.tunnels_active > 0 {
        return TbRuntimePmDecision::RefuseTunnels;
    }
    if !input.wake_armed {
        return TbRuntimePmDecision::RefuseNoWake;
    }
    if input.idle_ms < input.threshold_ms {
        return TbRuntimePmDecision::DeferIdle;
    }
    TbRuntimePmDecision::Suspend
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn tb_runtime_pm_decision_code(decision: TbRuntimePmDecision) -> u32 {
    match decision {
        TbRuntimePmDecision::Suspend => 0,
        TbRuntimePmDecision::DeferIdle => 1,
        TbRuntimePmDecision::RefuseTunnels => 2,
        TbRuntimePmDecision::RefuseXdomain => 3,
        TbRuntimePmDecision::RefuseNoWake => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn tb_runtime_pm_is_refusal(decision: TbRuntimePmDecision) -> bool {
    matches!(
        decision,
        TbRuntimePmDecision::RefuseTunnels
            | TbRuntimePmDecision::RefuseXdomain
            | TbRuntimePmDecision::RefuseNoWake
    )
}

#[cfg(test)]
mod tb_runtime_pm_wave3700_tests {
    use super::*;

    #[test]
    fn tb_runtime_pm_decision_table() {
        assert_eq!(
            decide_tb_runtime_pm(TbRuntimePmInput {
                tunnels_active: 0,
                xdomain_logged_in: true,
                wake_armed: true,
                idle_ms: 10000,
                threshold_ms: 1000
            }),
            TbRuntimePmDecision::RefuseXdomain
        );
        assert_eq!(
            decide_tb_runtime_pm(TbRuntimePmInput {
                tunnels_active: 1,
                xdomain_logged_in: false,
                wake_armed: true,
                idle_ms: 10000,
                threshold_ms: 1000
            }),
            TbRuntimePmDecision::RefuseTunnels
        );
        assert_eq!(
            decide_tb_runtime_pm(TbRuntimePmInput {
                tunnels_active: 0,
                xdomain_logged_in: false,
                wake_armed: false,
                idle_ms: 10000,
                threshold_ms: 1000
            }),
            TbRuntimePmDecision::RefuseNoWake
        );
        assert_eq!(
            decide_tb_runtime_pm(TbRuntimePmInput {
                tunnels_active: 0,
                xdomain_logged_in: false,
                wake_armed: true,
                idle_ms: 10,
                threshold_ms: 1000
            }),
            TbRuntimePmDecision::DeferIdle
        );
        assert_eq!(
            decide_tb_runtime_pm(TbRuntimePmInput {
                tunnels_active: 0,
                xdomain_logged_in: false,
                wake_armed: true,
                idle_ms: 10000,
                threshold_ms: 1000
            }),
            TbRuntimePmDecision::Suspend
        );
        assert_eq!(tb_runtime_pm_decision_code(TbRuntimePmDecision::Suspend), 0);
        assert!(tb_runtime_pm_is_refusal(TbRuntimePmDecision::RefuseTunnels));
    }
}
