// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Thermal management (B19): Linux mvm/tt.c for AX200/AX201/AX210 and
//! mld/thermal.c for Bz/Sc, with fw/api/phy.h layouts.
//!
//! - CT-kill. `CT_KILL_NOTIFICATION` (or, without firmware thermal
//!   management, the host handler at `ct_kill_entry`) enters CT-kill: the
//!   radio is hardware-blocked (`iwl_m{vm,ld}_set_ctkill` ->
//!   `wiphy_rfkill_set_hw_state`), so cfg80211 shuts the interfaces down and
//!   the device stops. It exits after `ct_kill_duration` (5 s).
//! - Firmware thermal management (`iwl_mvm_is_tt_in_fw`: capabilities
//!   `CT_KILL_BY_FW` and `TEMP_THS_REPORT_SUPPORT`; always on mld): an empty
//!   `TEMP_REPORTING_THRESHOLDS_CMD` at init hands CT-kill and TX backoff to
//!   firmware. Otherwise mvm runs the host handler (`iwl_mvm_tt_handler`) on
//!   every DTS measurement: dynamic SMPS, TX backoff steps
//!   (`REPLY_THERMAL_MNG_BACKOFF`) and the throttling state.
//! - cTDP. `CTDP_CONFIG_CMD` START with a linear budget over 20 cooling
//!   states (mvm behind `CTDP_SUPPORT`; mld always), the maximum chosen per
//!   RF type or from the BIOS SPLC limit.
//! - `THERMAL_DUAL_CHAIN_REQUEST` (mvm without RLC offload): firmware asks
//!   for static SMPS on a 160MHz HE link (`IWL_MVM_SMPS_REQ_FW`).
// iwlwifi.ko runs the init commands and notification intake only; the
// runtime/cooling/SMPS consumers are built in.
#![cfg_attr(not(feature = "builtin"), allow(dead_code))]
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

pub(in crate::iwlwifi) const PHY_OPS_GROUP: u8 = 4;
/// `CMD_DTS_MEASUREMENT_TRIGGER_WIDE`.
pub(in crate::iwlwifi) const DTS_MEASUREMENT_TRIGGER: u8 = 0x00;
pub(in crate::iwlwifi) const CTDP_CONFIG: u8 = 0x03;
pub(in crate::iwlwifi) const TEMP_REPORTING_THRESHOLDS: u8 = 0x04;
pub(in crate::iwlwifi) const CT_KILL_NOTIFICATION: u8 = 0xfe;
pub(in crate::iwlwifi) const DTS_MEASUREMENT_NOTIF_WIDE: u8 = 0xff;
/// Legacy-group `DTS_MEASUREMENT_NOTIFICATION`.
pub(in crate::iwlwifi) const DTS_MEASUREMENT_NOTIFICATION: u8 = 0xdd;
pub(in crate::iwlwifi) const REPLY_THERMAL_MNG_BACKOFF: u8 = 0x7e;
/// Legacy command ids go out in `LONG_GROUP` (`DEF_ID`).
const LONG_GROUP: u8 = 1;
/// `DATA_PATH_GROUP` `THERMAL_DUAL_CHAIN_REQUEST`.
pub(in crate::iwlwifi) const THERMAL_DUAL_CHAIN_REQUEST: (u8, u8) = (5, 0xf6);

/// `IWL_UCODE_TLV_CAPA_*` (fw/file.h).
pub(in crate::iwlwifi) mod capa {
    pub const EXTENDED_DTS_MEASURE: usize = 64;
    pub const CT_KILL_BY_FW: usize = 74;
    pub const TEMP_THS_REPORT_SUPPORT: usize = 75;
    pub const CTDP_SUPPORT: usize = 76;
}

/// `IWL_M{VM,LD}_NUM_CTDP_STEPS`, `IWL_M{VM,LD}_MIN_CTDP_BUDGET_MW`.
pub(in crate::iwlwifi) const NUM_CTDP_STEPS: u32 = 20;
pub(in crate::iwlwifi) const MIN_CTDP_BUDGET_MW: u32 = 150;
/// `IWL_MAX_DTS_TRIPS`.
pub(in crate::iwlwifi) const MAX_DTS_TRIPS: usize = 8;
/// `enum iwl_ctdp_cmd_operation`.
pub(in crate::iwlwifi) const CTDP_OPERATION_START: u32 = 1;

/// Which Linux op-mode drives the radio.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) enum OpMode {
    Mvm,
    Mld,
}

/// `IWL_CFG_RF_TYPE_*` (iwl-config.h).
mod rf {
    pub const JF2: u32 = 0x105;
    pub const JF1: u32 = 0x108;
    pub const HR2: u32 = 0x10a;
    pub const HR1: u32 = 0x10c;
    pub const GF: u32 = 0x10d;
    pub const FM: u32 = 0x112;
}

/// `iwl_mvm_ctdp_get_max_budget` / `iwl_mld_ctdp_get_max_budget` from the
/// `CSR_HW_RF_ID` value and the BIOS power limit (`iwl_bios_get_pwr_limit`:
/// 16-bit in ACPI, 32-bit in UEFI; used only inside
/// [`MIN_CTDP_BUDGET_MW`, default]).
pub(in crate::iwlwifi) fn max_budget(op: OpMode, rf_id: u32, bios_limit: u64) -> u32 {
    let rf_type = (rf_id & 0x0fff_f000) >> 12;
    let cdb = (rf_id & 0x1000_0000) != 0;
    let default = match rf_type {
        rf::JF2 | rf::JF1 if op == OpMode::Mvm => 2000,
        rf::HR2 | rf::HR1 if op == OpMode::Mvm => 2400,
        rf::GF if cdb => 5200,
        rf::GF => 2880,
        rf::FM => 3450,
        _ => 5550,
    };
    if bios_limit != 0
        && bios_limit != 0xffff
        && bios_limit != 0xffff_ffff
        && bios_limit >= u64::from(MIN_CTDP_BUDGET_MW)
        && bios_limit <= u64::from(default)
    {
        return bios_limit as u32;
    }
    default
}

/// The linear cTDP scale: state 0 is the full budget, state 19 the minimum.
pub(in crate::iwlwifi) fn ctdp_budget(max_budget: u32, state: u8) -> u32 {
    let state = u32::from(state).min(NUM_CTDP_STEPS - 1);
    (max_budget.saturating_sub(MIN_CTDP_BUDGET_MW) * (NUM_CTDP_STEPS - 1 - state))
        / (NUM_CTDP_STEPS - 1)
        + MIN_CTDP_BUDGET_MW
}

/// `struct iwl_ctdp_cmd` {operation, budget, window_size = 0}.
pub(in crate::iwlwifi) fn ctdp_command(operation: u32, budget: u32) -> [u8; 12] {
    let mut body = [0; 12];
    body[..4].copy_from_slice(&operation.to_le_bytes());
    body[4..8].copy_from_slice(&budget.to_le_bytes());
    body
}

/// `struct temp_report_ths_cmd`: the valid trips, sorted ascending (the
/// thermal core's trips, compressed as `iwl_m{vm,ld}_send_temp_report_ths`
/// does). With no valid trip it is the empty command sent at init.
pub(in crate::iwlwifi) fn temp_report_command(trips: &[Option<i16>]) -> [u8; 20] {
    let mut thresholds: Vec<i16> = trips.iter().flatten().copied().collect();
    thresholds.truncate(MAX_DTS_TRIPS);
    thresholds.sort_unstable();
    let mut body = [0; 20];
    body[..4].copy_from_slice(&(thresholds.len() as u32).to_le_bytes());
    for (index, threshold) in thresholds.iter().enumerate() {
        body[4 + 2 * index..6 + 2 * index].copy_from_slice(&threshold.to_le_bytes());
    }
    body
}

/// `REPLY_THERMAL_MNG_BACKOFF`: one u32 backoff.
pub(in crate::iwlwifi) fn backoff_command(backoff: u32) -> [u8; 4] {
    backoff.to_le_bytes()
}

/// `struct ct_kill_notif` (v1/v2: le16 temperature, u8 dts, u8 scheme).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) struct CtKill {
    pub temperature: u16,
    pub dts: u8,
    pub scheme: u8,
}
pub(in crate::iwlwifi) fn parse_ct_kill(payload: &[u8]) -> Option<CtKill> {
    let bytes = payload.get(..4)?;
    Some(CtKill {
        temperature: u16::from_le_bytes([bytes[0], bytes[1]]),
        dts: bytes[2],
        scheme: bytes[3],
    })
}

/// `struct iwl_dts_measurement_notif{,_v1}`: the temperature (a negative
/// value is clamped to zero, as mvm does) and, for v2, the crossed trip.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Dts {
    pub temperature: i32,
    pub threshold: Option<u32>,
}
pub(in crate::iwlwifi) fn parse_dts(payload: &[u8]) -> Option<Dts> {
    let temp = i32::from_le_bytes(payload.get(..4)?.try_into().ok()?);
    payload.get(4..8)?;
    let threshold = payload
        .get(8..12)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()));
    Some(Dts {
        temperature: temp,
        threshold,
    })
}

/// `struct iwl_thermal_dual_chain_request`: true for
/// `THERMAL_DUAL_CHAIN_REQ_DISABLE` (static SMPS).
pub(in crate::iwlwifi) fn parse_dual_chain(payload: &[u8]) -> Option<bool> {
    let event = u32::from_le_bytes(payload.get(..4)?.try_into().ok()?);
    Some(event == 1)
}

/// `struct iwl_tt_params`; AX200/AX201/AX210 configurations carry none, so
/// `iwl_mvm_default_tt_params` applies.
#[derive(Clone, Copy, Debug)]
pub(in crate::iwlwifi) struct Params {
    pub ct_kill_entry: i32,
    pub ct_kill_exit: i32,
    pub ct_kill_duration_s: u64,
    pub dynamic_smps_entry: i32,
    pub dynamic_smps_exit: i32,
    pub tx_protection_entry: i32,
    pub tx_protection_exit: i32,
    pub tx_backoff: [(i32, u32); 6],
}
pub(in crate::iwlwifi) const DEFAULT_PARAMS: Params = Params {
    ct_kill_entry: 118,
    ct_kill_exit: 96,
    ct_kill_duration_s: 5,
    dynamic_smps_entry: 114,
    dynamic_smps_exit: 110,
    tx_protection_entry: 114,
    tx_protection_exit: 108,
    tx_backoff: [
        (112, 200),
        (113, 600),
        (114, 1200),
        (115, 2000),
        (116, 4000),
        (117, 10000),
    ],
};
/// `IWL_MLD_CT_KILL_DURATION`.
const MLD_CT_KILL_DURATION_S: u64 = 5;

/// What one host-handler or notification step asks the caller to do.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Effects {
    /// Entered CT-kill: stop the device.
    pub ct_kill: bool,
    /// Record this temperature (degrees C) in the thermal zone.
    pub temperature: Option<i32>,
}

/// The cooling device's state (`cooling_dev.cur_state`) and a pending
/// `set_cur_state` request, shared with the registered cooling device.
#[derive(Debug, Default)]
pub(in crate::iwlwifi) struct Cooling {
    current: AtomicU8,
    requested: AtomicU8,
    pending: AtomicBool,
}
impl Cooling {
    /// `iwl_m{vm,ld}_tcool_set_cur_state`; states beyond the last step are
    /// refused (`-EINVAL`).
    pub(in crate::iwlwifi) fn request(&self, state: u32) -> bool {
        if state >= NUM_CTDP_STEPS {
            return false;
        }
        self.requested.store(state as u8, Ordering::Release);
        self.pending.store(true, Ordering::Release);
        true
    }
    pub(in crate::iwlwifi) fn current(&self) -> u8 {
        self.current.load(Ordering::Acquire)
    }
    fn take(&self) -> Option<u8> {
        self.pending
            .swap(false, Ordering::AcqRel)
            .then(|| self.requested.load(Ordering::Acquire))
    }
    fn pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }
    fn applied(&self, state: u8) {
        self.current.store(state, Ordering::Release);
    }
}

/// NARF's cooling level (0..=255, `narf_power::thermal::CoolingDevice`)
/// as one of the 20 cTDP states, rounded to the nearest.
pub(in crate::iwlwifi) fn cooling_state(level: u8) -> u32 {
    (u32::from(level) * (NUM_CTDP_STEPS - 1) + 127) / 255
}

/// One firmware command of the thermal owner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::iwlwifi) struct Command {
    pub group: u8,
    pub command: u8,
    pub body: Vec<u8>,
    /// The cooling state a cTDP START applies.
    pub cooling_state: Option<u8>,
}

/// `struct iwl_mvm_tt_mgmt` / mld thermal state for one radio.
#[derive(Debug)]
pub(in crate::iwlwifi) struct State {
    op: OpMode,
    /// `iwl_mvm_is_tt_in_fw` (always for mld).
    tt_in_fw: bool,
    /// cTDP commands are sent: mvm `iwl_mvm_is_ctdp_supported`; mld always.
    ctdp: bool,
    /// RLC is offloaded (`RLC_CONFIG_CMD` v3+): no dual-chain requests.
    rlc_offload: bool,
    params: Params,
    power_budget_mw: u32,
    /// `mvm->temperature`.
    temperature: Option<i32>,
    /// `IWL_MVM_STATUS_HW_CTKILL` / `radio_kill.ct` and its exit deadline
    /// (cycles).
    ct_kill: Option<u64>,
    /// `tt->dynamic_smps`, `tt->tx_backoff`, `tt->min_backoff`,
    /// `tt->throttle`.
    dynamic_smps: bool,
    tx_backoff: u32,
    min_backoff: u32,
    throttle: bool,
    /// A host-handler backoff change awaiting `REPLY_THERMAL_MNG_BACKOFF`.
    backoff_pending: Option<u32>,
    /// `mvm->fw_static_smps_request`.
    fw_static_smps: bool,
    pub(in crate::iwlwifi) cooling: alloc::sync::Arc<Cooling>,
}

impl State {
    /// `iwl_m{vm,ld}_thermal_initialize`. `min_backoff` is 0 for these
    /// families (no `pwr_tx_backoffs` configuration).
    pub(in crate::iwlwifi) fn new(
        op: OpMode,
        capability: impl Fn(usize) -> bool,
        rlc_offload: bool,
        rf_id: u32,
        bios_limit: u64,
    ) -> Self {
        let tt_in_fw = op == OpMode::Mld
            || capability(capa::CT_KILL_BY_FW) && capability(capa::TEMP_THS_REPORT_SUPPORT);
        Self {
            op,
            tt_in_fw,
            ctdp: op == OpMode::Mld || capability(capa::CTDP_SUPPORT),
            rlc_offload,
            params: DEFAULT_PARAMS,
            power_budget_mw: max_budget(op, rf_id, bios_limit),
            temperature: None,
            ct_kill: None,
            dynamic_smps: false,
            tx_backoff: 0,
            min_backoff: 0,
            throttle: false,
            backoff_pending: None,
            fw_static_smps: false,
            cooling: alloc::sync::Arc::new(Cooling::default()),
        }
    }

    pub(in crate::iwlwifi) fn tt_in_fw(&self) -> bool {
        self.tt_in_fw
    }
    pub(in crate::iwlwifi) fn ctdp(&self) -> bool {
        self.ctdp
    }
    pub(in crate::iwlwifi) fn power_budget_mw(&self) -> u32 {
        self.power_budget_mw
    }
    pub(in crate::iwlwifi) fn in_ct_kill(&self) -> bool {
        self.ct_kill.is_some()
    }
    pub(in crate::iwlwifi) fn throttling(&self) -> bool {
        self.throttle
    }
    pub(in crate::iwlwifi) fn tx_backoff(&self) -> u32 {
        self.tx_backoff
    }

    /// The init commands, in `iwl_mvm_up` / `iwl_mld_config_fw` order:
    /// TEMP_REPORTING_THRESHOLDS (mvm only with firmware thermal
    /// management; otherwise the minimal TX backoff), then cTDP START with
    /// the current cooling state.
    pub(in crate::iwlwifi) fn boot_commands(&mut self) -> Vec<Command> {
        let mut commands = Vec::new();
        if self.tt_in_fw {
            commands.push(Command {
                group: PHY_OPS_GROUP,
                command: TEMP_REPORTING_THRESHOLDS,
                body: temp_report_command(&[None; MAX_DTS_TRIPS]).to_vec(),
                cooling_state: None,
            });
        } else {
            // iwl_mvm_tt_tx_backoff(mvm, 0): max(0, min_backoff).
            self.backoff_pending = None;
            commands.push(Command {
                group: LONG_GROUP,
                command: REPLY_THERMAL_MNG_BACKOFF,
                body: backoff_command(self.min_backoff).to_vec(),
                cooling_state: None,
            });
        }
        if self.ctdp {
            commands.push(self.ctdp_start(self.cooling.current()));
        }
        commands
    }

    /// A boot or runtime command was acknowledged.
    pub(in crate::iwlwifi) fn command_done(&mut self, command: &Command) {
        match (command.group, command.command) {
            (LONG_GROUP, REPLY_THERMAL_MNG_BACKOFF) => {
                self.tx_backoff = u32::from_le_bytes(command.body[..4].try_into().unwrap());
            }
            (PHY_OPS_GROUP, CTDP_CONFIG) => {
                if let Some(state) = command.cooling_state {
                    self.cooling.applied(state);
                }
            }
            _ => {}
        }
    }

    fn ctdp_start(&self, state: u8) -> Command {
        Command {
            group: PHY_OPS_GROUP,
            command: CTDP_CONFIG,
            body: ctdp_command(
                CTDP_OPERATION_START,
                ctdp_budget(self.power_budget_mw, state),
            )
            .to_vec(),
            cooling_state: Some(state),
        }
    }

    /// The next runtime command: a cooling-state change (cTDP START, only
    /// where cTDP is used) or a host-handler TX backoff change.
    pub(in crate::iwlwifi) fn next_command(&mut self) -> Option<Command> {
        if let Some(backoff) = self.backoff_pending.take() {
            return Some(Command {
                group: LONG_GROUP,
                command: REPLY_THERMAL_MNG_BACKOFF,
                body: backoff_command(backoff).to_vec(),
                cooling_state: None,
            });
        }
        let state = self.cooling.take()?;
        self.ctdp.then(|| self.ctdp_start(state))
    }
    pub(in crate::iwlwifi) fn command_pending(&self) -> bool {
        self.backoff_pending.is_some() || self.ctdp && self.cooling.pending()
    }
    /// Firmware is not running: Linux refuses a cooling change (`-EIO`)
    /// and a host backoff change cannot be sent.
    pub(in crate::iwlwifi) fn discard_commands(&mut self) {
        self.backoff_pending = None;
        let _ = self.cooling.take();
    }

    /// `iwl_mvm_enter_ctkill` / `iwl_mld_handle_ct_kill_notif`.
    fn enter_ct_kill(&mut self, now: u64) -> bool {
        if self.ct_kill.is_some() {
            return false;
        }
        if !self.tt_in_fw {
            self.throttle = false;
            self.dynamic_smps = false;
        }
        let duration = match self.op {
            OpMode::Mvm => self.params.ct_kill_duration_s,
            OpMode::Mld => MLD_CT_KILL_DURATION_S,
        };
        self.ct_kill =
            Some(now.wrapping_add(narf_time::wall::ns_to_cycles(duration * 1_000_000_000)));
        true
    }

    /// `check_exit_ctkill` / `iwl_mld_exit_ctkill` after the CT-kill
    /// duration. Returns true when CT-kill ended at `now`.
    pub(in crate::iwlwifi) fn tick(&mut self, now: u64) -> bool {
        match self.ct_kill {
            Some(deadline) if now.wrapping_sub(deadline) as i64 >= 0 => {
                self.ct_kill = None;
                true
            }
            _ => false,
        }
    }

    /// One firmware notification of the thermal owner. `None` when it is
    /// not a thermal notification.
    pub(in crate::iwlwifi) fn notification(
        &mut self,
        group: u8,
        command: u8,
        payload: &[u8],
        now: u64,
    ) -> Option<Effects> {
        let mut effects = Effects::default();
        match (group, command) {
            (PHY_OPS_GROUP, CT_KILL_NOTIFICATION) => {
                // mvm uses RX_HANDLER_GRP with the struct size; a short
                // notification is dropped.
                let notif = parse_ct_kill(payload)?;
                effects.temperature = Some(i32::from(notif.temperature));
                effects.ct_kill = self.enter_ct_kill(now);
            }
            (PHY_OPS_GROUP, DTS_MEASUREMENT_NOTIF_WIDE) | (0, DTS_MEASUREMENT_NOTIFICATION)
                if group == PHY_OPS_GROUP || self.op == OpMode::Mvm =>
            {
                self.temperature_notification(payload, now, &mut effects);
            }
            THERMAL_DUAL_CHAIN_REQUEST if self.op == OpMode::Mvm => {
                // IWL_FW_CHECK: firmware handles it with RLC offload.
                if !self.rlc_offload {
                    if let Some(disable) = parse_dual_chain(payload) {
                        self.fw_static_smps = disable;
                    }
                }
            }
            _ => return None,
        }
        Some(effects)
    }

    /// `iwl_mvm_temp_notif` / `iwl_mld_handle_temp_notif`.
    fn temperature_notification(&mut self, payload: &[u8], now: u64, effects: &mut Effects) {
        // mvm: handled synchronously in CT-kill.
        if self.op == OpMode::Mvm && self.ct_kill.is_some() {
            return;
        }
        let Some(dts) = parse_dts(payload) else {
            return;
        };
        if self.op == OpMode::Mld && dts.temperature < 0 {
            return;
        }
        let temperature = dts.temperature.max(0);
        effects.temperature = Some(temperature);
        if !self.tt_in_fw {
            // iwl_mvm_tt_temp_changed.
            if self.temperature != Some(temperature) {
                self.temperature = Some(temperature);
                effects.ct_kill = self.handle(temperature, now);
            }
            return;
        }
        // The crossed trip (0xFF: not a trip) would update the zone;
        // IWL_MAX_DTS_TRIPS bounds it. The temperature is recorded either way.
        let _ = dts.threshold;
    }

    /// `iwl_mvm_tt_handler` with the default parameters (all supported).
    /// Returns true when it entered CT-kill.
    fn handle(&mut self, temperature: i32, now: u64) -> bool {
        let params = self.params;
        if temperature >= params.ct_kill_entry {
            return self.enter_ct_kill(now);
        }
        if temperature <= params.ct_kill_exit {
            // iwl_mvm_exit_ctkill (a no-op outside CT-kill).
            self.ct_kill = None;
            return false;
        }
        let mut throttle_enable = false;
        if !self.dynamic_smps && temperature >= params.dynamic_smps_entry {
            self.dynamic_smps = true;
            throttle_enable = true;
        } else if self.dynamic_smps && temperature <= params.dynamic_smps_exit {
            self.dynamic_smps = false;
        }
        // TX protection: rs_fw_tx_protection is a no-op with firmware rate
        // scaling (every claimed family), so only the throttle state moves.
        if temperature >= params.tx_protection_entry {
            throttle_enable = true;
        }
        // Linux sends the backoff synchronously; a change not yet sent
        // counts as the current one.
        let current = self.backoff_pending.unwrap_or(self.tx_backoff);
        let mut tx_backoff = self.min_backoff;
        for (step_temperature, backoff) in params.tx_backoff {
            if temperature < step_temperature {
                break;
            }
            tx_backoff = self.min_backoff.max(backoff);
        }
        if tx_backoff != self.min_backoff {
            throttle_enable = true;
        }
        let mut current = current;
        if current != tx_backoff {
            current = tx_backoff.max(self.min_backoff);
            self.backoff_pending = Some(current);
        }
        if !self.throttle && throttle_enable {
            self.throttle = true;
        } else if self.throttle
            && !self.dynamic_smps
            && current == self.min_backoff
            && temperature <= params.tx_protection_exit
        {
            self.throttle = false;
        }
        false
    }

    /// The thermal SMPS requests for a station link: `IWL_MVM_SMPS_REQ_TT`
    /// (DYNAMIC while the host handler throttles) and whether
    /// `IWL_MVM_SMPS_REQ_FW` asks for STATIC (on a 160MHz HE link).
    pub(in crate::iwlwifi) fn smps(&self) -> (super::smps::Mode, bool) {
        let thermal = if self.dynamic_smps {
            super::smps::Mode::Dynamic
        } else {
            super::smps::Mode::Automatic
        };
        (thermal, self.fw_static_smps)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "thermal_tests.rs"]
mod tests;
