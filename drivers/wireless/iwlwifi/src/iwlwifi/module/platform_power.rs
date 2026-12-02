//! BIOS power preparation, module build (`runtime_mld_power.rs` built in).
//!
//! Built in, the MLD owner reads the platform's optional ACPI WRDS/EWRD/WGDS
//! and PPAG objects (through the delegated power owner) and SMBIOS vendor
//! approval, then publishes PPAG, SAR and geographic SAR before the first
//! emission. Linux treats every one of those tables as optional: absent
//! tables publish nothing and the firmware keeps its own limits. A module has
//! no KABI to evaluate the device's ACPI objects, so the module build takes
//! that absent-tables path: preparation succeeds without publishing a
//! command, once per firmware generation, exactly as built in on a platform
//! without the tables.
use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Initial,
    Ready,
}

#[derive(Default, Debug)]
pub(super) struct State {
    phase: Phase,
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
        if self.platform_power.phase == Phase::Ready {
            return Ok(());
        }
        if self.format == rx_rfh::CompletionFormat::Qu {
            return Err("MLD platform owner cannot replace Gen2 signed power preparation");
        }
        if self.failed {
            return Err("MLD platform power is already applied, pending or failed");
        }
        self.source_fence()?.invoke(|| Ok(()))?;
        self.platform_power.phase = Phase::Ready;
        Ok(())
    }

    /// No KABI reaches the platform's ACPI/UEFI tables: no POWER_TABLE
    /// flag is derived and no BIOS command is published (`bios.rs` built in).
    /// No BIOS access in the module (B23 KABI gap): no DSBR, STEP, ECKV or
    /// PHY filters in the boot context.
    pub(in crate::iwlwifi) fn bios_boot_config(
        &mut self,
    ) -> super::super::boot_context::BootConfig {
        Default::default()
    }
    /// No BIOS access in the module (B23 KABI gap): no 32K clock flag.
    pub(in crate::iwlwifi) fn mvm89_ext_clock_valid(&mut self) -> bool {
        false
    }
    pub(in crate::iwlwifi) fn gen2_bios_acquire(&mut self) -> u16 {
        0
    }
    pub(in crate::iwlwifi) async fn gen2_bios_publish(
        &mut self,
        _stage: Gen2Bios,
    ) -> Result<(), &'static str> {
        Ok(())
    }
}

/// The two `iwl_mvm_up` points where Linux publishes BIOS commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::iwlwifi) enum Gen2Bios {
    Lari,
    Power,
}
