// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Optional BIOS power preparation for the current native MLD firmware owner.
//! Every command uses the ordinary correlated RFH/TFH path. Once publishing
//! begins, cancellation/errors require reset; a new read cannot erase limits.
use super::super::mld_power::Inputs;
use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Initial,
    Publishing,
    Ready,
    Failed,
}

#[cfg(feature = "kernel-test")]
#[path = "runtime_mld_power_tests.rs"]
mod tests;
#[derive(Default, Debug)]
pub(super) struct State {
    phase: Phase,
    // Boxed: the BIOS table set is ~550 bytes and Hardware lives in
    // every station/boot future (build/frame-budget.txt).
    pub(super) inputs: Option<alloc::boxed::Box<Inputs>>,
    pub(super) receipts: Vec<(u8, u8, u16)>,
}
impl Hardware {
    pub(in crate::iwlwifi) fn current_policy_domain(
        &self,
    ) -> Result<alloc::sync::Arc<narf_wireless::reg::RegulatoryDomain>, &'static str> {
        self.rf_policy
            .as_ref()
            .ok_or("Intel power update has no current RF authority")?
            .domain()
    }
    pub(in crate::iwlwifi) async fn ensure_platform_power(&mut self) -> Result<(), &'static str> {
        match self.platform_power.phase {
            Phase::Ready => return Ok(()),
            Phase::Publishing | Phase::Failed => {
                return Err("MLD platform power requires a fresh native generation")
            }
            Phase::Initial => {}
        }
        if self.format == rx_rfh::CompletionFormat::Qu {
            return Err("MLD platform owner cannot replace Gen2 signed power preparation");
        }
        self.source_fence()?.invoke(|| Ok(()))?;
        #[cfg(any(test, feature = "kernel-test"))]
        let input = if model::is_model(self) {
            // This explicit RAM backend has no physical BIOS companion.
            // Native BIOS/receipt tests supply their real fixture snapshot.
            Inputs::unavailable(super::super::mld_power::InputStatus::Unavailable)
        } else {
            super::super::mld_platform::read_for(self.device, &self.cap, self.bios_profile())
        };
        #[cfg(not(any(test, feature = "kernel-test")))]
        let input =
            super::super::mld_platform::read_for(self.device, &self.cap, self.bios_profile());
        self.prepare_platform_power_using(alloc::boxed::Box::new(input))
            .await
    }

    fn bios_revision(&self, source: u8, group: u8, command: u8, default: u8) -> u8 {
        let api = super::super::firmware_api::FirmwareApi {
            bios_commands: Some(&self.bios_versions),
            ..Default::default()
        };
        api.bios_revision(source, group, command, default)
    }
    /// Linux's op-mode for this device: `mld/` drives Bz and later
    /// (`iwl_drv_is_wifi7_supported`), `mvm/` drives AX200/AX201/AX210.
    pub(in crate::iwlwifi) fn bios_mld(&self) -> bool {
        self.format == rx_rfh::CompletionFormat::Bz
    }
    /// The Linux reader branches for this device.
    pub(in crate::iwlwifi) fn bios_profile(&self) -> super::super::bios::Profile {
        // SOC_CONFIG_CMD_FLAGS_DISCRETE is the inverse of `integrated`.
        let integrated = self
            .runtime_configuration()
            .is_ok_and(|runtime| runtime.soc[0] & 1 == 0);
        super::super::bios::Profile {
            mld: self.bios_mld(),
            ax210: self.format != rx_rfh::CompletionFormat::Qu,
            bz: self.bios_mld(),
            integrated,
            geo_support: super::super::bios::geo_support(self.platform_facts.ucode_version),
            dmi: Default::default(),
        }
    }
    /// The radio's `CSR_HW_RFID_TYPE` (RF-ID register 0x9c, bits12..23).
    fn rf_type(&mut self) -> u32 {
        (self.mmio.read(0x9c) >> 12) & 0xfff
    }
    /// Build the BIOS command sequence in Linux order: LARI (sent after
    /// SoC configuration), then PPAG, SAR, geographic SAR, SGOM, TAS and
    /// the AP-type table.
    pub(in crate::iwlwifi) fn bios_commands(
        &mut self,
        input: &Inputs,
        mld: bool,
    ) -> Result<Vec<super::super::bios_cmd::Command>, &'static str> {
        let rf_type = self.rf_type();
        let version = |id: (u8, u8)| self.command_version(id.0, id.1);
        let bios_revision =
            |source: u8, id: (u8, u8), default: u8| self.bios_revision(source, id.0, id.1, default);
        let cx = super::super::bios_cmd::Context {
            facts: self.platform_facts,
            version: &version,
            bios_revision: &bios_revision,
            rf_type,
            ax210: self.format != rx_rfh::CompletionFormat::Qu,
        };
        let mut commands = super::super::bios_cmd::lari(input, &cx, mld);
        commands.extend(super::super::bios_cmd::power(input, &cx, mld)?);
        Ok(commands)
    }
    pub(in crate::iwlwifi) async fn prepare_platform_power_using(
        &mut self,
        // Boxed: an async fn's arguments live in every suspend state.
        input: alloc::boxed::Box<Inputs>,
    ) -> Result<(), &'static str> {
        if self.platform_power.phase != Phase::Initial || self.failed {
            return Err("MLD platform power is already applied, pending or failed");
        }
        if self.format == rx_rfh::CompletionFormat::Qu {
            return Err("MLD platform owner on the signed Gen2 profile");
        }
        let mld = self.bios_mld();
        let commands = self.bios_commands(&input, mld)?;
        self.source_fence()?.invoke(|| Ok(()))?;
        self.platform_power.inputs = Some(input);
        self.platform_power.phase = Phase::Publishing;
        for super::super::bios_cmd::Command {
            id: (group, command),
            body,
        } in commands
        {
            // The PPAG/SAR/geo receipts are retained as empty ACKs; Linux
            // ignores the LARI/SGOM/TAS/AP-type response contents.
            let strict = matches!((group, command), (4, 7) | (1, 0x9f) | (4, 5));
            let receipt = match self.command(group, command, &body).await {
                Ok(receipt) if !strict || receipt.payload.is_empty() => receipt,
                Ok(_) => {
                    self.platform_power.phase = Phase::Failed;
                    self.fail();
                    return Err("unexpected MLD platform-power receipt payload");
                }
                Err(reason) => {
                    self.platform_power.phase = Phase::Failed;
                    self.fail();
                    return Err(reason);
                }
            };
            self.platform_power
                .receipts
                .push((group, command, receipt.header.sequence));
        }
        let final_proof = self
            .source_fence()
            .and_then(|fence| fence.invoke(|| Ok(())));
        if let Err(reason) = final_proof {
            self.platform_power.phase = Phase::Failed;
            self.fail();
            return Err(reason);
        }
        self.platform_power.phase = Phase::Ready;
        Ok(())
    }

    /// The BIOS boot configuration (bios.rs `boot_config`), read at the
    /// first Gen3 start as Linux reads it at op-mode start and kept across
    /// restarts. Gen2 (context-info v1 has none of it) and models keep the
    /// defaults.
    #[inline(never)]
    pub(in crate::iwlwifi) fn bios_boot_config(
        &mut self,
    ) -> super::super::boot_context::BootConfig {
        if self.format == rx_rfh::CompletionFormat::Qu {
            return Default::default();
        }
        if let Some(config) = self.thermal.as_ref().and_then(|t| t.boot_config) {
            return config;
        }
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) {
            return Default::default();
        }
        let config = super::super::mld_platform::boot_config_for(
            self.device,
            &self.cap,
            self.bios_profile(),
        );
        self.thermal
            .get_or_insert_with(Default::default)
            .boot_config = Some(config);
        config
    }

    /// AX210 (mvm API89) `iwl_mvm_get_bios_tables`' ECKV, read once at boot
    /// before the first POWER_TABLE (`iwl_mvm_power_update_device`): the
    /// 32K clock flag of every later device power command too. mld (Bz/Sc)
    /// does not use it; Gen2 reads it with its BIOS tables.
    #[inline(never)]
    pub(in crate::iwlwifi) fn mvm89_ext_clock_valid(&mut self) -> bool {
        if !self.is_mvm89() {
            return false;
        }
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) {
            return self.power_save_firmware.ext_clock_valid;
        }
        let valid = super::super::mld_platform::ext_clock_valid_for(self.device, &self.cap);
        self.power_save_firmware.ext_clock_valid = valid;
        valid
    }

    /// Gen2 (AX200/AX201) `mvm/` reads: `iwl_mvm_get_bios_tables` at
    /// op-mode start. Returns the POWER_TABLE flags Linux derives from them
    /// (`DEVICE_POWER_FLAGS_32K_CLK_VALID_MSK` for a valid ECKV clock).
    // Out of line: the BIOS table set is a ~550-byte local that would sit in
    // the async boot chain's poll frame (build/frame-budget.txt).
    #[inline(never)]
    pub(in crate::iwlwifi) fn gen2_bios_acquire(&mut self) -> u16 {
        let profile = super::super::bios::Profile {
            ax210: false,
            mld: false,
            bz: false,
            ..self.bios_profile()
        };
        #[cfg(any(test, feature = "kernel-test"))]
        let input = if model::is_model(self) {
            Inputs::unavailable(super::super::mld_power::InputStatus::Unavailable)
        } else {
            super::super::mld_platform::read_for(self.device, &self.cap, profile)
        };
        #[cfg(not(any(test, feature = "kernel-test")))]
        let input = super::super::mld_platform::read_for(self.device, &self.cap, profile);
        let flags = if input.extra.eckv.is_some_and(|value| value != 0) {
            1 << 12
        } else {
            0
        };
        self.platform_power.inputs = Some(alloc::boxed::Box::new(input));
        flags
    }
    /// Publish one `iwl_mvm_up` BIOS stage from the tables read by
    /// [`Self::gen2_bios_acquire`]: LARI after SoC configuration, then
    /// PPAG, SAR, geographic SAR, SGOM and TAS after device power. Linux
    /// sends these without examining the response payload.
    pub(in crate::iwlwifi) async fn gen2_bios_publish(
        &mut self,
        stage: Gen2Bios,
    ) -> Result<(), &'static str> {
        let input = self
            .platform_power
            .inputs
            .take()
            .ok_or("Gen2 BIOS tables were not acquired")?;
        let rf_type = self.rf_type();
        let commands = {
            let version = |id: (u8, u8)| self.command_version(id.0, id.1);
            let bios_revision = |source: u8, id: (u8, u8), default: u8| {
                self.bios_revision(source, id.0, id.1, default)
            };
            let cx = super::super::bios_cmd::Context {
                facts: self.platform_facts,
                version: &version,
                bios_revision: &bios_revision,
                rf_type,
                ax210: false,
            };
            match stage {
                Gen2Bios::Lari => Ok(super::super::bios_cmd::lari(&input, &cx, false)),
                Gen2Bios::Power => super::super::bios_cmd::power(&input, &cx, false),
            }
        };
        self.platform_power.inputs = Some(input);
        for command in commands? {
            let receipt = self
                .command(command.id.0, command.id.1, &command.body)
                .await?;
            self.platform_power.receipts.push((
                command.id.0,
                command.id.1,
                receipt.header.sequence,
            ));
        }
        Ok(())
    }
}

/// The two `iwl_mvm_up` points where Linux publishes BIOS commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::iwlwifi) enum Gen2Bios {
    Lari,
    Power,
}
