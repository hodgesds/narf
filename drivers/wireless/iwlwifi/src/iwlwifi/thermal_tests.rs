// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Thermal management against Linux mvm/tt.c, mld/thermal.c and
//! fw/api/phy.h.
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

const HR: u32 = 0x10a << 12;
const GF: u32 = 0x10d << 12;
const FM: u32 = 0x112 << 12;
const CDB: u32 = 1 << 28;

fn caps(list: &'static [usize]) -> impl Fn(usize) -> bool {
    move |bit| list.contains(&bit)
}
fn later(now: u64, seconds: u64) -> u64 {
    now.wrapping_add(narf_time::wall::ns_to_cycles(seconds * 1_000_000_000))
}
fn dts(temperature: i32, threshold: Option<u32>) -> alloc::vec::Vec<u8> {
    let mut body = temperature.to_le_bytes().to_vec();
    body.extend_from_slice(&0u32.to_le_bytes());
    if let Some(threshold) = threshold {
        body.extend_from_slice(&threshold.to_le_bytes());
    }
    body
}

/// `struct iwl_ctdp_cmd`, `struct temp_report_ths_cmd` (sorted, compressed
/// trips) and the u32 backoff.
fn smoke_iwl_thermal_command_layouts() -> TestResult {
    if ctdp_command(1, 2400) != [1, 0, 0, 0, 0x60, 0x09, 0, 0, 0, 0, 0, 0] {
        return TestResult::Fail("cTDP command layout differs from iwl_ctdp_cmd");
    }
    if temp_report_command(&[None; MAX_DTS_TRIPS]) != [0; 20] {
        return TestResult::Fail("empty temperature-threshold command is not all zero");
    }
    let mut trips = [None; MAX_DTS_TRIPS];
    trips[0] = Some(90);
    trips[3] = Some(-5);
    trips[7] = Some(50);
    let body = temp_report_command(&trips);
    if body[..4] != 3u32.to_le_bytes()
        || body[4..10] != [0xfb, 0xff, 50, 0, 90, 0]
        || body[10..] != [0; 10]
    {
        return TestResult::Fail("trips not compressed and sorted as s16");
    }
    if backoff_command(1200) != [0xb0, 0x04, 0, 0] {
        return TestResult::Fail("TX backoff is not one le32");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/thermal",
    smoke_iwl_thermal_command_layouts
);

/// `iwl_m{vm,ld}_ctdp_get_max_budget` and the 20-step linear scale.
fn smoke_iwl_thermal_ctdp_budget_matches_linux() -> TestResult {
    let cases = [
        (OpMode::Mvm, HR, 0, 2400),
        (OpMode::Mvm, GF, 0, 2880),
        (OpMode::Mvm, GF | CDB, 0, 5200),
        (OpMode::Mvm, FM, 0, 3450),
        (OpMode::Mvm, 0x113 << 12, 0, 5550),
        // mld has no JF/HR budget.
        (OpMode::Mld, HR, 0, 5550),
        (OpMode::Mld, FM, 0, 3450),
        // A BIOS limit inside [150, default] wins; 0xffff, 0xffffffff,
        // below 150 or above the default do not.
        (OpMode::Mvm, FM, 2000, 2000),
        (OpMode::Mvm, FM, 150, 150),
        (OpMode::Mvm, FM, 149, 3450),
        (OpMode::Mvm, FM, 3451, 3450),
        (OpMode::Mvm, FM, 0xffff, 3450),
        (OpMode::Mld, 0, 0xffff_ffff, 5550),
    ];
    for (op, rf, bios, expected) in cases {
        if max_budget(op, rf, bios) != expected {
            return TestResult::Fail("cTDP maximum budget differs from Linux");
        }
    }
    if ctdp_budget(2400, 0) != 2400 || ctdp_budget(2400, 19) != 150 || ctdp_budget(2400, 10) != 1215
    {
        return TestResult::Fail("cTDP linear scale differs from iwl_mvm_ctdp_command");
    }
    if cooling_state(0) != 0 || cooling_state(128) != 10 || cooling_state(255) != 19 {
        return TestResult::Fail("cooling level does not map onto the 20 cTDP states");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/thermal",
    smoke_iwl_thermal_ctdp_budget_matches_linux
);

/// `struct ct_kill_notif`, `iwl_dts_measurement_notif{,_v1}` and
/// `iwl_thermal_dual_chain_request`.
fn smoke_iwl_thermal_notification_parsing() -> TestResult {
    if parse_ct_kill(&[0x76, 0, 3, 1])
        != Some(CtKill {
            temperature: 118,
            dts: 3,
            scheme: 1,
        })
        || parse_ct_kill(&[0x76, 0, 3]).is_some()
    {
        return TestResult::Fail("CT-kill notification layout");
    }
    if parse_dts(&dts(45, None))
        != Some(Dts {
            temperature: 45,
            threshold: None,
        })
        || parse_dts(&dts(45, Some(2))).and_then(|d| d.threshold) != Some(2)
        || parse_dts(&[0; 6]).is_some()
    {
        return TestResult::Fail("DTS measurement notification layout");
    }
    if parse_dual_chain(&[1, 0, 0, 0]) != Some(true)
        || parse_dual_chain(&[0, 0, 0, 0]) != Some(false)
        || parse_dual_chain(&[1]).is_some()
    {
        return TestResult::Fail("dual-chain request layout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/thermal",
    smoke_iwl_thermal_notification_parsing
);

/// The init commands of `iwl_mvm_up` and `iwl_mld_config_fw`.
fn smoke_iwl_thermal_boot_commands_follow_op_mode_gates() -> TestResult {
    let in_fw = State::new(OpMode::Mvm, caps(&[74, 75, 76]), false, FM, 0).boot_commands();
    if in_fw.len() != 2
        || (in_fw[0].group, in_fw[0].command, &in_fw[0].body[..]) != (4, 4, &[0; 20][..])
        || (in_fw[1].group, in_fw[1].command) != (4, 3)
        || in_fw[1].body != ctdp_command(1, 3450)
        || in_fw[1].cooling_state != Some(0)
    {
        return TestResult::Fail("mvm with firmware thermal management: thresholds then cTDP");
    }
    // CT_KILL_BY_FW alone is not firmware thermal management.
    let host = State::new(OpMode::Mvm, caps(&[74]), false, HR, 0).boot_commands();
    if host.len() != 1
        || (host[0].group, host[0].command, &host[0].body[..]) != (1, 0x7e, &[0; 4][..])
    {
        return TestResult::Fail("host thermal management sends the minimal TX backoff only");
    }
    let mld = State::new(OpMode::Mld, caps(&[]), true, 0, 0).boot_commands();
    if mld.len() != 2
        || (mld[0].group, mld[0].command) != (4, 4)
        || mld[1].body != ctdp_command(1, 5550)
    {
        return TestResult::Fail("mld always sends thresholds and cTDP");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/thermal",
    smoke_iwl_thermal_boot_commands_follow_op_mode_gates
);

/// CT-kill entry from the notification, mvm ignoring DTS measurements
/// while in it, and the 5 s exit.
fn smoke_iwl_thermal_ct_kill_enters_once_and_exits_after_duration() -> TestResult {
    let mut state = State::new(OpMode::Mvm, caps(&[74, 75]), false, HR, 0);
    let now = 1_000;
    let effects = state.notification(4, 0xfe, &[0x77, 0, 1, 0], now);
    if effects
        != Some(Effects {
            ct_kill: true,
            temperature: Some(119),
        })
        || !state.in_ct_kill()
    {
        return TestResult::Fail("CT-kill notification did not enter CT-kill");
    }
    if state
        .notification(4, 0xfe, &[0x77, 0, 1, 0], now)
        .is_some_and(|e| e.ct_kill)
    {
        return TestResult::Fail("second CT-kill notification re-entered");
    }
    if state.notification(4, 0xff, &dts(60, Some(0xff)), now) != Some(Effects::default()) {
        return TestResult::Fail("mvm handled a DTS measurement during CT-kill");
    }
    if state.tick(later(now, 4)) || !state.in_ct_kill() {
        return TestResult::Fail("CT-kill exited before its duration");
    }
    if !state.tick(later(now, 5)) || state.in_ct_kill() {
        return TestResult::Fail("CT-kill did not exit after its duration");
    }
    // mld consumes the temperature even after the exit; its legacy id is
    // not an mld notification.
    let mut mld = State::new(OpMode::Mld, caps(&[]), true, 0, 0);
    if mld.notification(0, 0xdd, &dts(50, None), now).is_some()
        || mld.notification(4, 0xff, &dts(-3, Some(1)), now) != Some(Effects::default())
        || mld
            .notification(4, 0xff, &dts(70, Some(1)), now)
            .and_then(|e| e.temperature)
            != Some(70)
    {
        return TestResult::Fail("mld DTS notification handling differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/thermal",
    smoke_iwl_thermal_ct_kill_enters_once_and_exits_after_duration
);

/// `iwl_mvm_tt_handler` with `iwl_mvm_default_tt_params`: TX backoff
/// steps, dynamic SMPS entry/exit and host CT-kill.
fn smoke_iwl_thermal_host_handler_steps() -> TestResult {
    let mut state = State::new(OpMode::Mvm, caps(&[]), false, HR, 0);
    let _ = state.boot_commands();
    let now = 1_000;
    let step = |state: &mut State, temperature: i32| {
        state.notification(0, 0xdd, &dts(temperature, None), now)
    };
    step(&mut state, 100);
    if state.command_pending() || state.throttling() {
        return TestResult::Fail("throttled below the first backoff step");
    }
    step(&mut state, 112);
    let Some(command) = state.next_command() else {
        return TestResult::Fail("112C did not request the first backoff step");
    };
    if (command.group, command.command, &command.body[..]) != (1, 0x7e, &200u32.to_le_bytes()[..])
        || !state.throttling()
    {
        return TestResult::Fail("first backoff step differs");
    }
    state.command_done(&command);
    if state.tx_backoff() != 200 {
        return TestResult::Fail("acknowledged backoff not recorded");
    }
    step(&mut state, 114);
    if state.smps() != (super::super::smps::Mode::Dynamic, false)
        || state.next_command().map(|c| c.body) != Some(vec![0xb0, 0x04, 0, 0])
    {
        return TestResult::Fail("114C: dynamic SMPS and the 1200 backoff");
    }
    step(&mut state, 110);
    if state.smps().0 != super::super::smps::Mode::Automatic
        || state.next_command().map(|c| c.body) != Some(vec![0; 4])
    {
        return TestResult::Fail("110C: dynamic SMPS exit and backoff back to minimum");
    }
    if step(&mut state, 118).map(|e| e.ct_kill) != Some(true) || !state.in_ct_kill() {
        return TestResult::Fail("118C did not enter host CT-kill");
    }
    if state.smps().0 != super::super::smps::Mode::Automatic || state.throttling() {
        return TestResult::Fail("host CT-kill kept throttling state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/thermal",
    smoke_iwl_thermal_host_handler_steps
);

/// The cooling device's cTDP states and `THERMAL_DUAL_CHAIN_REQUEST`.
fn smoke_iwl_thermal_cooling_and_dual_chain_requests() -> TestResult {
    let mut state = State::new(OpMode::Mvm, caps(&[74, 75, 76]), false, HR, 0);
    if state.cooling.request(20) || state.command_pending() {
        return TestResult::Fail("a state beyond the last cTDP step was accepted");
    }
    if !state.cooling.request(5) || !state.command_pending() {
        return TestResult::Fail("cooling request not pending");
    }
    let Some(command) = state.next_command() else {
        return TestResult::Fail("cooling request produced no cTDP command");
    };
    if command.body != ctdp_command(1, ctdp_budget(2400, 5)) || command.cooling_state != Some(5) {
        return TestResult::Fail("cooling cTDP budget differs");
    }
    state.command_done(&command);
    if state.cooling.current() != 5 || state.boot_commands()[1].cooling_state != Some(5) {
        return TestResult::Fail("applied cooling state not kept for the next boot");
    }
    let mut no_ctdp = State::new(OpMode::Mvm, caps(&[74, 75]), false, HR, 0);
    no_ctdp.cooling.request(3);
    if no_ctdp.command_pending() || no_ctdp.next_command().is_some() {
        return TestResult::Fail("cTDP sent without CTDP_SUPPORT");
    }
    if state.notification(5, 0xf6, &[1, 0, 0, 0], 0).is_none()
        || state.smps() != (super::super::smps::Mode::Automatic, true)
    {
        return TestResult::Fail("dual-chain disable not recorded");
    }
    state.notification(5, 0xf6, &[0, 0, 0, 0], 0);
    if state.smps().1 {
        return TestResult::Fail("dual-chain enable not recorded");
    }
    let mut offload = State::new(OpMode::Mvm, caps(&[]), true, HR, 0);
    offload.notification(5, 0xf6, &[1, 0, 0, 0], 0);
    if offload.smps().1 {
        return TestResult::Fail("dual-chain request honoured with RLC offload");
    }
    let mut mld = State::new(OpMode::Mld, caps(&[]), true, 0, 0);
    if mld.notification(5, 0xf6, &[1, 0, 0, 0], 0).is_some() {
        return TestResult::Fail("mld consumed a dual-chain request");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/thermal",
    smoke_iwl_thermal_cooling_and_dual_chain_requests
);
