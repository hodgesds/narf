// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! The transport's thermal owner (thermal.rs): the init commands of
//! `iwl_mvm_up` / `iwl_mld_config_fw`, thermal notification intake on the
//! receive path, CT-kill timing, runtime cTDP/backoff commands, and (built
//! in) the thermal zone and cooling device Linux registers
//! (`iwl_m{vm,ld}_thermal_zone_register`, `..._cooling_device_register`).
// iwlwifi.ko runs the init commands and notification intake only.
#![cfg_attr(not(feature = "builtin"), allow(dead_code))]
use super::super::thermal::{self, OpMode};
use super::*;

/// The radio's thermal state (from its first boot), the hardware-kill
/// state last reported to cfg80211, and the framework registrations.
#[derive(Default)]
pub(in crate::iwlwifi) struct Thermal {
    state: Option<thermal::State>,
    /// The hardware-kill state last given to `wiphy_rfkill_set_hw_state`.
    radio_kill_reported: bool,
    /// `STATUS_RFKILL_HW`: CSR_GP_CNTRL `HW_RF_KILL_SW` (bit 27) reads 0.
    hw_rfkill: bool,
    /// `narf_power::thermal` zone id (`iwlwifi_<n>`).
    #[cfg(feature = "builtin")]
    zone: Option<u32>,
    #[cfg(feature = "builtin")]
    cooling: Option<alloc::sync::Arc<dyn narf_power::thermal::CoolingDevice>>,
}

impl core::fmt::Debug for Thermal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IwlThermal")
            .field("state", &self.state)
            .field("radio_kill_reported", &self.radio_kill_reported)
            .field("hw_rfkill", &self.hw_rfkill)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "builtin")]
impl Drop for Thermal {
    /// `iwl_m{vm,ld}_cooling_device_unregister`. NARF's thermal registry
    /// has no zone removal; the zone keeps its last temperature.
    fn drop(&mut self) {
        if let Some(cooling) = self.cooling.take() {
            let cap = narf_power::bootstrap_thermal_authority();
            let _ = narf_power::thermal::unregister_cooling_device(&cap, &cooling);
        }
    }
}

/// `iwl_m{vm,ld}_tcool_*`: NARF's 0..=255 cooling level as a cTDP state.
#[cfg(feature = "builtin")]
#[derive(Debug)]
struct Cooling(alloc::sync::Arc<thermal::Cooling>);

#[cfg(feature = "builtin")]
impl narf_power::thermal::CoolingDevice for Cooling {
    fn name(&self) -> &'static str {
        "iwlwifi"
    }
    fn set_level(&self, level: u8) {
        self.0.request(thermal::cooling_state(level));
    }
}

#[cfg(feature = "builtin")]
static ZONES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

impl Hardware {
    fn thermal_op(&self) -> OpMode {
        if self.format == rx_rfh::CompletionFormat::Bz {
            OpMode::Mld
        } else {
            OpMode::Mvm
        }
    }

    fn thermal_owner(&mut self) -> &mut Thermal {
        self.thermal.get_or_insert_with(Default::default)
    }
    fn thermal_state(&self) -> Option<&thermal::State> {
        self.thermal.as_ref()?.state.as_ref()
    }
    fn thermal_state_mut(&mut self) -> Option<&mut thermal::State> {
        self.thermal.as_mut()?.state.as_mut()
    }

    /// `iwl_bios_get_pwr_limit` for the cTDP budget: the acquired BIOS
    /// tables when present (Gen2 reads them before boot), otherwise a direct
    /// SPLC read as Linux does at op-mode start.
    #[cfg(feature = "builtin")]
    fn thermal_bios_limit(&self) -> u64 {
        if let Some(input) = self.platform_power.inputs.as_ref() {
            return input.extra.splc;
        }
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) {
            return 0;
        }
        super::super::mld_platform::pwr_limit_for(self.device, &self.cap)
    }
    /// The module has no ACPI/UEFI KABI: no BIOS limit.
    #[cfg(feature = "module")]
    fn thermal_bios_limit(&self) -> u64 {
        0
    }

    /// `iwl_m{vm,ld}_thermal_initialize`.
    fn thermal_initialize(&mut self) {
        let op = self.thermal_op();
        let rlc_offload = !super::super::smps::mvm_feature(self.version(5, 8).map(|v| v.0));
        let rf_id = self.mmio.read(0x9c);
        let facts = self.platform_facts;
        let state = thermal::State::new(
            op,
            |bit| facts.capa(bit),
            rlc_offload,
            rf_id,
            self.thermal_bios_limit(),
        );
        #[cfg(all(feature = "builtin", any(test, feature = "kernel-test")))]
        let register = !model::is_model(self);
        #[cfg(all(feature = "builtin", not(any(test, feature = "kernel-test"))))]
        let register = true;
        let owner = self.thermal_owner();
        owner.state = Some(state);
        #[cfg(feature = "builtin")]
        if register {
            owner.register();
        }
    }

    /// `iwl_m{vm,ld}_thermal_initialize` on the radio's first boot, then
    /// the init commands: TEMP_REPORTING_THRESHOLDS (or the minimal TX
    /// backoff without firmware thermal management) and cTDP START. Linux
    /// sends them in any command version; NARF sends only version 1 (or an
    /// unversioned command) and skips another.
    pub(in crate::iwlwifi) async fn thermal_boot(&mut self) -> Result<(), &'static str> {
        if self.thermal_state().is_none() {
            self.thermal_initialize();
        }
        let commands = self
            .thermal_state_mut()
            .map(thermal::State::boot_commands)
            .unwrap_or_default();
        for command in commands {
            if !matches!(
                self.command_version(command.group, command.command),
                None | Some(1)
            ) {
                continue;
            }
            self.command(command.group, command.command, &command.body)
                .await?;
            if let Some(state) = self.thermal_state_mut() {
                state.command_done(&command);
            }
        }
        Ok(())
    }

    /// Thermal notifications, consumed on the receive path. `Ok(true)` when
    /// the packet was one; an error when it entered CT-kill, so the
    /// transport stops (cfg80211 takes the device down on the hard block).
    pub(super) fn thermal_notification(&mut self, packet: &Packet) -> Result<bool, &'static str> {
        let Some(thermal) = self.thermal.as_mut() else {
            return Ok(false);
        };
        let Some(effects) = thermal.state.as_mut().and_then(|state| {
            state.notification(
                packet.header.group_id,
                packet.header.cmd,
                &packet.payload,
                narf_time::now_cycles(),
            )
        }) else {
            return Ok(false);
        };
        #[cfg(feature = "builtin")]
        if let (Some(zone), Some(temperature)) = (thermal.zone, effects.temperature) {
            let _ = narf_power::thermal::record_temp(zone, temperature.saturating_mul(1000));
        }
        if effects.ct_kill {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "iwlwifi: Enter CT Kill ({} C)",
                effects.temperature.unwrap_or_default()
            );
            return Err("Wi-Fi thermal CT-kill");
        }
        Ok(true)
    }

    /// mvm/rfi.c `iwl_rfi_deactivate_notif_handler`: firmware reports that
    /// RFI mitigation was deactivated (SYSTEM_GROUP `RFI_DEACTIVATE_NOTIF`,
    /// `struct iwl_rfi_deactivate_notif`); mvm logs the reason. mld has no
    /// handler. Linux never activates RFI (`iwl_rfi_supported()` is false),
    /// so neither does NARF.
    pub(super) fn rfi_notification(&self, packet: &Packet) -> bool {
        if (packet.header.group_id, packet.header.cmd) != (2, 0xff)
            || self.thermal_op() != OpMode::Mvm
            || packet.payload.len() < 4
        {
            return false;
        }
        let reason = u32::from_le_bytes(packet.payload[..4].try_into().unwrap());
        use core::fmt::Write;
        let _ = writeln!(
            narf_console::Writer,
            "iwlwifi: RFIm is deactivated, reason = {reason}"
        );
        true
    }

    /// The radio is hardware-killed: CT-kill or the RF-kill switch
    /// (`iwl_mvm_is_radio_killed`, mld `radio_kill.hw || radio_kill.ct`).
    pub(in crate::iwlwifi) fn radio_killed(&self) -> bool {
        self.thermal_state().is_some_and(thermal::State::in_ct_kill)
            || self
                .thermal
                .as_ref()
                .is_some_and(|thermal| thermal.hw_rfkill)
    }

    /// `iwl_pcie_handle_rfkill_irq` / `iwl_pcie_check_hw_rf_kill`: record
    /// the switch state read from CSR_GP_CNTRL (`iwl_is_rfkill_set`).
    pub(super) fn set_hw_rfkill(&mut self, killed: bool) {
        let owner = self.thermal_owner();
        if owner.hw_rfkill != killed {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "iwlwifi: RF_KILL bit toggled to {} radio",
                if killed { "disable" } else { "enable" }
            );
            owner.hw_rfkill = killed;
        }
    }

    /// Read the RF-kill switch (`iwl_is_rfkill_set`) under the caller's
    /// PCI authority. The RAM model has no switch; an all-ones read
    /// (device gone) is ignored.
    pub(super) fn read_hw_rfkill(&mut self) {
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) {
            return;
        }
        let value = self.mmio.read(super::super::regs::CSR_GP_CNTRL);
        if value != u32::MAX {
            self.set_hw_rfkill(value & (1 << 27) == 0);
        }
    }
    /// [`Self::read_hw_rfkill`] under the transport's source fence, for a
    /// stopped device.
    fn sample_hw_rfkill(&mut self) {
        #[cfg(any(test, feature = "kernel-test"))]
        if model::is_model(self) {
            return;
        }
        let Ok(value) = self.source_fence().and_then(|fence| {
            fence.invoke(|| Ok(self.mmio.read(super::super::regs::CSR_GP_CNTRL)))
        }) else {
            return;
        };
        if value != u32::MAX {
            self.set_hw_rfkill(value & (1 << 27) == 0);
        }
    }

    /// Advance the CT-kill exit timer and return the radio's hardware-kill
    /// state when it changed since the last call, for
    /// `wiphy_rfkill_set_hw_state`.
    pub(in crate::iwlwifi) fn radio_kill_changed(&mut self) -> Option<bool> {
        // A stopped transport has its interrupts masked: watch the switch
        // for its release (Linux keeps only the RF-kill interrupt enabled
        // while the device is down, `iwl_enable_rfkill_int`).
        if self
            .thermal
            .as_ref()
            .is_some_and(|thermal| thermal.hw_rfkill)
        {
            self.sample_hw_rfkill();
        }
        if let Some(state) = self.thermal_state_mut() {
            if state.tick(narf_time::now_cycles()) {
                use core::fmt::Write;
                let _ = writeln!(narf_console::Writer, "iwlwifi: Exit CT Kill");
            }
        }
        let killed = self.radio_killed();
        let reported = self
            .thermal
            .as_ref()
            .is_some_and(|thermal| thermal.radio_kill_reported);
        if killed == reported {
            return None;
        }
        self.thermal_owner().radio_kill_reported = killed;
        Some(killed)
    }

    /// `wiphy_rfkill_set_hw_state` for a hardware-kill change.
    #[cfg(feature = "builtin")]
    pub(in crate::iwlwifi) fn report_radio_kill(&mut self, wiphy: u64) {
        if let Some(blocked) = self.radio_kill_changed() {
            narf_wireless::rfkill::set_hw_blocked(wiphy, blocked);
        }
    }

    /// The thermal SMPS requests (`IWL_MVM_SMPS_REQ_TT`, and whether
    /// `IWL_MVM_SMPS_REQ_FW` asks for STATIC on a 160MHz HE link).
    pub(in crate::iwlwifi) fn thermal_smps(&self) -> (super::super::smps::Mode, bool) {
        self.thermal_state().map_or(
            (super::super::smps::Mode::Automatic, false),
            thermal::State::smps,
        )
    }

    pub(in crate::iwlwifi) fn thermal_pending(&self) -> bool {
        !self.failed
            && self
                .thermal_state()
                .is_some_and(thermal::State::command_pending)
    }

    /// Send the pending runtime thermal commands: a cooling-state cTDP
    /// START (`iwl_m{vm,ld}_tcool_set_cur_state`) and a host-handler
    /// `REPLY_THERMAL_MNG_BACKOFF`. Without running firmware they are
    /// dropped, as Linux refuses them (`-EIO`).
    pub(in crate::iwlwifi) async fn service_thermal(&mut self) -> Result<(), &'static str> {
        for _ in 0..4 {
            let stopped = self.failed || !self.armed;
            let Some(state) = self.thermal_state_mut() else {
                return Ok(());
            };
            if stopped {
                state.discard_commands();
                return Ok(());
            }
            let Some(command) = state.next_command() else {
                return Ok(());
            };
            if !matches!(
                self.command_version(command.group, command.command),
                None | Some(1)
            ) {
                continue;
            }
            self.command(command.group, command.command, &command.body)
                .await?;
            if let Some(state) = self.thermal_state_mut() {
                state.command_done(&command);
            }
        }
        Ok(())
    }
}

#[cfg(feature = "builtin")]
impl Thermal {
    /// `iwl_m{vm,ld}_cooling_device_register` (mvm only with cTDP) and
    /// `iwl_m{vm,ld}_thermal_zone_register` (mvm only with firmware thermal
    /// management). The zone's trips start invalid (`THERMAL_TEMP_INVALID`),
    /// so it never crosses a band: warning and critical are unreachable.
    fn register(&mut self) {
        use alloc::format;
        let Some(state) = self.state.as_ref() else {
            return;
        };
        let (ctdp, tt_in_fw, shared) = (state.ctdp(), state.tt_in_fw(), state.cooling.clone());
        let cap = narf_power::bootstrap_thermal_authority();
        if ctdp && self.cooling.is_none() {
            let cooling: alloc::sync::Arc<dyn narf_power::thermal::CoolingDevice> =
                alloc::sync::Arc::new(Cooling(shared));
            if narf_power::thermal::register_cooling_device(&cap, cooling.clone()).is_ok() {
                self.cooling = Some(cooling);
            }
        }
        if tt_in_fw && self.zone.is_none() {
            let index = ZONES.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
            let name = format!("iwlwifi_{}", index & 0xff);
            self.zone = narf_power::thermal::register_zone(&cap, &name, i32::MAX, i32::MAX).ok();
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "runtime_thermal_tests.rs"]
mod tests;
