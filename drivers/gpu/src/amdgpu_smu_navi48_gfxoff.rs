// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SMU14 GFXOFF policy and mailbox, shared by GC12.0.0 and GC12.0.1.
use super::*;
const FEATURE: u64 = 1 << 18; // FEATURE_GFXOFF_BIT
impl<I: Io> Engine<I> {
    /// Start the GFXOFF controller's PMFW side. FEATURE_GFXOFF already runs
    /// from hw_init (`smu_v14_0_2_init_allowed_features` allows it and
    /// EnableAllSmuFeatures starts it for a board that selects it); this
    /// checks it still does, with every protection, and sends DisallowGfxOff
    /// so PMFW matches the controller's starting request count of one
    /// (`adev->gfx.gfx_off_req_count`, which Linux assumes without a
    /// message).
    pub(super) async fn configure_gfxoff(&mut self) -> Result<bool, Error> {
        if self.features & FEATURE == 0 {
            self.access(|_| ())?;
            return Ok(false);
        }
        self.power.ok_or(Error::Invalid)?;
        let resume = self.begin_runtime()?;
        let result = async {
            self.access(|io| io.check_policy())??;
            let running = self.running().await?;
            if running & FEATURE == 0 || !self.protected(running) {
                return Err(Error::Features(running));
            }
            self.command(0x29, 0).await?; // PPSMC_MSG_DisallowGfxOff
            Ok(true)
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
    pub(super) async fn gfx_off_control(&mut self, allow: bool) -> Result<(), Error> {
        if self.power.is_none_or(|p| p.enabled & FEATURE == 0) {
            return Err(Error::Invalid);
        }
        let resume = self.begin_runtime()?;
        let result = async {
            let enabled = self.running().await?;
            if enabled & FEATURE == 0 || !self.protected(enabled) {
                return Err(Error::Features(enabled));
            }
            self.command(if allow { 0x28 } else { 0x29 }, 0).await?;
            Ok(())
        }
        .await;
        self.end_runtime(resume, &result);
        result
    }
}
impl Smu {
    pub(crate) fn gfxoff_supported(&self) -> bool {
        self.engine.features & FEATURE != 0
    }
    pub(crate) async fn configure_gfxoff(&mut self) -> Result<bool, Error> {
        self.engine.configure_gfxoff().await
    }
    pub(crate) async fn gfx_off_control(&mut self, allow: bool) -> Result<(), Error> {
        self.engine.gfx_off_control(allow).await
    }
}
