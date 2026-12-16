// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Runtime workload, display clock relaxation and the suspend/reset power
//! steps under the platform owner.
use super::*;
use crate::amdgpu_gfx12_gating as gating;
impl ColdBoot {
    /// GC's part of `amdgpu_device_set_cg_state`:
    /// `gfx_v12_0_set_clockgating_state` runs
    /// `gfx_v12_0_update_gfx_clock_gating(gate)` with the die's soc24
    /// cg_flags. Linux gates at late init, after every IP's hw_init, and
    /// ungates first in `amdgpu_device_ip_suspend_phase1` before any reset
    /// or suspend. The sequence also owns CP_INT_CNTL_RING0's GUI-idle
    /// enables, so it runs while the fault service is not armed (before
    /// `start_interrupt_service`, after `stop_for_reset`), never racing its
    /// read/modify/write of that register or its armed-value checks. A
    /// failure is logged and the transition goes on, as Linux's sequence
    /// (which returns 0, its safe-mode timeout only logged) does.
    pub(crate) async fn set_gfx_clock_gating(&mut self, gate: bool) {
        let hw = &self.sequence.backend;
        // SAFETY: every caller holds OWNER, which excludes the other RLC
        // safe-mode user (queue reset) and every CP/SDMA interrupt-control
        // writer; the fault service is not armed. GC is powered: GFXOFF has
        // not started yet (boot) or the caller's GC reference keeps it
        // disallowed (quiesce).
        let result = match unsafe { gating::Gating::new(&hw.gpu, hw.authority) } {
            Ok(mut owner) => owner
                .update_gfx_clock_gating(gate)
                .await
                .and_then(|()| owner.clockgating_state()),
            Err(e) => Err(e),
        };
        use core::fmt::Write as _;
        let state = if gate { "on" } else { "off" };
        let _ = match result {
            Ok(flags) => writeln!(
                narf_console::Writer,
                "amdgpu: navi48 GFX clock gating {state} (active {flags:#x})"
            ),
            Err(e) => writeln!(
                narf_console::Writer,
                "amdgpu: navi48 GFX clock gating {state} failed: {e:?}"
            ),
        };
    }
    /// The SMU half of `amdgpu_device_ip_suspend_phase1`, before a reset or
    /// suspend: `amdgpu_dpm_set_df_cstate(DF_CSTATE_DISALLOW)` ("Per PMFW
    /// team's suggestion, driver needs to handle gfxoff and df cstate
    /// features disablement for gpu reset"). A failure is logged and the
    /// transition goes on, as Linux's `dev_warn` does; without an SMU owner
    /// there is nothing to send (Linux's `-EOPNOTSUPP`).
    pub(crate) async fn disallow_df_cstate(&mut self) {
        let Ok(mut slot) = self.smu_slot().await else {
            return;
        };
        let Some(smu) = slot.as_mut() else {
            return;
        };
        if let Err(e) = smu.set_df_cstate(false).await {
            let _ = core::fmt::Write::write_fmt(
                &mut narf_console::Writer,
                format_args!("amdgpu: navi48 failed to disallow df cstate: {e:?}\n"),
            );
        }
    }
    /// Watermark and floor acknowledgements belong to the matching DCN owner.
    pub(super) async fn configure_display_saving(&mut self) -> Result<(), clocks::Error> {
        let status = self.display_clock_status()?;
        if status.state != clocks::State::Applied || !status.watermarks_ready {
            return Ok(());
        }
        let regs = self.sequence.backend.gpu.regs;
        let held = self
            .otg
            .as_ref()
            .map_err(|_| clocks::Error::Busy)?
            .all_held();
        self.clocks
            .as_mut()
            .map_err(|e| *e)?
            .admit_dynamic_power(regs, &held)
            .await?;
        Ok(())
    }
    pub(crate) fn power_profile(&self) -> smu::PowerProfile {
        self.power_profile
    }
    pub(crate) async fn set_profile_tuned(
        &mut self,
        profile: smu::PowerProfile,
        custom: smu::CustomCoefficients,
    ) -> Result<Option<smu::ProfileCoefficients>, Error> {
        // Resume replays the selection before the fresh IRQ proofs. This
        // PPSMC-only operation requires stable display owners, not proof-ready
        // client queues.
        if self.fams2_pending
            || self.dccg.as_ref().is_ok_and(|d| {
                !matches!(d.status().state, dccg::State::Ready | dccg::State::Applied)
            })
            || self.otg.as_ref().is_ok_and(|o| !o.status().state.settled())
            || self.clocks.as_ref().is_ok_and(|c| {
                matches!(
                    c.status().state,
                    clocks::State::Starting | clocks::State::Applying | clocks::State::Failed(_)
                )
            })
        {
            return Err(Error::Busy);
        }
        let mut slot = self.smu_slot().await?;
        slot.as_mut()
            .ok_or(Error::Invalid)?
            .set_profile_tuned(profile, custom)
            .await
            .map_err(Error::Smu)?;
        // The retained selection is also what a reset/resume successor replays.
        self.power_profile = profile;
        self.custom_profile = slot.as_mut().ok_or(Error::Invalid)?.custom_coefficients();
        let coefficients = slot.as_ref().and_then(smu::Smu::profile_coefficients);
        self.sequence.backend.power = slot.as_ref().and_then(smu::Smu::power_status);
        Ok(coefficients)
    }
}
