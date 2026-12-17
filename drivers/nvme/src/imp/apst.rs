// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Autonomous Power State Transition (APST) model — the host-side
//! logic of Linux `drivers/nvme/host/core.c:nvme_configure_apst`,
//! kept free of hardware access so the table build is
//! fixture-testable. Wiring lives in `Controller::configure_apst`
//! (Set Features at bring-up and on `ps_max_latency_us` sysfs
//! writes); runtime PM and the board-conditional
//! `NVME_QUIRK_NO_APST` table remain the #3752 remainder.
//!
//! Linux heuristic (core.c comment): willing to spend at most 2% of
//! the time transitioning, so from any state enter the next deeper
//! non-operational state after idle `50 * (enlat + exlat)`, and never
//! autonomously enter a state whose exit latency exceeds
//! `ps_max_latency_us` (module param
//! `nvme_core.default_ps_max_latency_us`, default 25000; 0 disables
//! APST). Constants/layout from Linux `include/linux/nvme.h`
//! (`nvme_id_power_state`, `NVME_FEAT_AUTO_PST` = 0x0C,
//! `NVME_PS_FLAGS_NON_OP_STATE`) and the NVMe Base Spec APST table
//! entry (ITPS bits 2..0, ITPT bits 31..8, milliseconds).

use super::admin::{AdminSqe, OPC_SET_FEATURES};

/// Set Features FID: Autonomous Power State Transition
/// (Linux `NVME_FEAT_AUTO_PST`).
pub const FID_AUTO_PST: u8 = 0x0C;
/// Linux `default_ps_max_latency_us`.
pub const DEFAULT_PS_MAX_LATENCY_US: u64 = 25_000;
/// PSD array offset in Identify Controller (32 entries x 32 bytes).
pub const PSD_OFFSET: usize = 2048;
/// Power states a controller may report (NPSS is zero-based, max 31).
pub const MAX_POWER_STATES: usize = 32;
/// `nvme_id_power_state.flags` bit: non-operational state.
pub const PS_FLAGS_NON_OP_STATE: u8 = 1 << 1;

/// One Power State Descriptor (`struct nvme_id_power_state`, subset).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PowerStateDesc {
    /// Maximum power, centiwatts (bytes 0..1).
    pub max_power_cw: u16,
    /// Flags (byte 3); see [`PS_FLAGS_NON_OP_STATE`].
    pub flags: u8,
    /// Entry latency, microseconds (bytes 4..7).
    pub entry_lat_us: u32,
    /// Exit latency, microseconds (bytes 8..11).
    pub exit_lat_us: u32,
}

impl PowerStateDesc {
    pub fn is_non_operational(&self) -> bool {
        self.flags & PS_FLAGS_NON_OP_STATE != 0
    }
}

/// Decode the PSD array of an Identify Controller page for a
/// controller reporting `npss` (zero-based). Entries past the page
/// or past NPSS stay `None`.
pub fn parse_psd(id_ctrl: &[u8], npss: u8) -> [Option<PowerStateDesc>; MAX_POWER_STATES] {
    let mut out = [None; MAX_POWER_STATES];
    let count = (npss as usize + 1).min(MAX_POWER_STATES);
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        let off = PSD_OFFSET + i * 32;
        let Some(e) = id_ctrl.get(off..off + 12) else {
            break;
        };
        *slot = Some(PowerStateDesc {
            max_power_cw: u16::from_le_bytes([e[0], e[1]]),
            flags: e[3],
            entry_lat_us: u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
            exit_lat_us: u32::from_le_bytes([e[8], e[9], e[10], e[11]]),
        });
    }
    out
}

/// One APST table entry: transition to `itps` after `itpt_ms` idle.
/// Zero is "no autonomous transition".
pub fn encode_apst_entry(itps: u8, itpt_ms: u32) -> u64 {
    ((itpt_ms as u64 & 0x00FF_FFFF) << 8) | (itps as u64 & 0x7)
}

/// Inverse of [`encode_apst_entry`]; `None` for a zero entry.
pub fn decode_apst_entry(entry: u64) -> Option<(u8, u32)> {
    if entry == 0 {
        return None;
    }
    Some(((entry & 0x7) as u8, ((entry >> 8) & 0x00FF_FFFF) as u32))
}

/// Build the 32-entry APST table for `psd` under
/// `ps_max_latency_us`, returning `(table, apste)` — `apste` is the
/// Set Features CDW11 enable bit, false when no state qualifies or
/// the latency budget is 0 (Linux turns APST off then).
pub fn build_apst_table(
    psd: &[Option<PowerStateDesc>; MAX_POWER_STATES],
    ps_max_latency_us: u64,
) -> ([u64; MAX_POWER_STATES], bool) {
    let mut table = [0u64; MAX_POWER_STATES];
    if ps_max_latency_us == 0 {
        return (table, false);
    }
    let mut apste = false;
    // Deepest first: each state's entry is the next deeper qualifying
    // non-operational state found so far (`target` in Linux).
    let mut target = 0u64;
    for state in (0..MAX_POWER_STATES).rev() {
        table[state] = target;
        let Some(desc) = psd[state] else { continue };
        if !desc.is_non_operational() || desc.exit_lat_us as u64 > ps_max_latency_us {
            continue;
        }
        // Idle 50x the round-trip latency (2% transition budget),
        // rounded up to whole milliseconds, at least 1 ms.
        let total_us = desc.entry_lat_us as u64 + desc.exit_lat_us as u64;
        let transition_ms = (total_us * 50).div_ceil(1000).max(1);
        if transition_ms > 0x00FF_FFFF {
            continue;
        }
        target = encode_apst_entry(state as u8, transition_ms as u32);
        apste = true;
    }
    (table, apste)
}

/// Identify Controller byte 265: APSTA, bit 0 — the controller
/// supports Autonomous Power State Transitions at all (Linux
/// `nvme_configure_apst` returns early without it, whatever the
/// power-state descriptors say).
pub const APSTA_OFFSET: usize = 265;
/// APSTA bit: APST supported.
pub const APSTA_SUPPORTED: u8 = 1 << 0;

/// The bring-up decision for one Identify Controller page: gate on
/// APSTA first, then build the table from its PSD array under
/// `ps_max_latency_us`. A controller without APSTA (or a truncated
/// page) gets the all-zero table and `apste == false`, so the
/// caller sends no enabling Set Features — Linux parity, and the
/// gate the PM9A1-class wiring (#3752) calls.
pub fn configure_apst(id_ctrl: &[u8], ps_max_latency_us: u64) -> ([u64; MAX_POWER_STATES], bool) {
    let supported = id_ctrl
        .get(APSTA_OFFSET)
        .is_some_and(|apsta| apsta & APSTA_SUPPORTED != 0);
    if !supported {
        return ([0u64; MAX_POWER_STATES], false);
    }
    let npss = id_ctrl.get(263).copied().unwrap_or(0);
    build_apst_table(&parse_psd(id_ctrl, npss), ps_max_latency_us)
}

/// Serialise the table as the 256-byte Set Features data payload.
pub fn encode_apst_table(table: &[u64; MAX_POWER_STATES]) -> [u8; 256] {
    let mut out = [0u8; 256];
    for (i, entry) in table.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&entry.to_le_bytes());
    }
    out
}

/// Set Features — APST (FID 0x0C): CDW11 bit 0 = APSTE. The table
/// payload travels via PRP, programmed by the caller.
pub fn set_features_apst(cid: u16, apste: bool, prp1: u64) -> AdminSqe {
    AdminSqe {
        opcode: OPC_SET_FEATURES,
        cid,
        prp1,
        cdw10: FID_AUTO_PST as u32,
        cdw11: u32::from(apste),
        ..Default::default()
    }
}

// ── Fixture tests ─────────────────────────────────────────────────────

fn smoke_nvme_apst_table_build() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // Literal Identify Controller page: NPSS=4, PSD at 2048.
    // PS0/PS1 operational, PS2 non-op (100/500us), PS3 non-op
    // (2000/8000us), PS4 non-op exit 40000us (over the 25000 budget).
    let mut id = [0u8; 4096];
    id[263] = 4; // npss
    id[265] = 1; // apsta
    for (i, (flags, en, ex)) in [
        (0u8, 0u32, 0u32),
        (0, 0, 0),
        (PS_FLAGS_NON_OP_STATE, 100, 500),
        (PS_FLAGS_NON_OP_STATE, 2000, 8000),
        (PS_FLAGS_NON_OP_STATE, 5000, 40000),
    ]
    .iter()
    .enumerate()
    {
        let off = PSD_OFFSET + i * 32;
        id[off + 3] = *flags;
        id[off + 4..off + 8].copy_from_slice(&en.to_le_bytes());
        id[off + 8..off + 12].copy_from_slice(&ex.to_le_bytes());
    }
    let psd = parse_psd(&id, id[263]);
    if psd[2].map(|d| (d.entry_lat_us, d.exit_lat_us)) != Some((100, 500))
        || psd[5].is_some()
        || !psd[3].is_some_and(|d| d.is_non_operational())
    {
        return TestResult::Fail("PSD decode wrong");
    }
    let (table, apste) = build_apst_table(&psd, DEFAULT_PS_MAX_LATENCY_US);
    // From PS0/PS1 idle into PS2 after 50*600us=30ms; from PS2 into
    // PS3 after 50*10000us=500ms; PS3/PS4 have no deeper qualifying
    // state (PS4 exit latency exceeds the budget).
    let want = [
        Some((2u8, 30u32)),
        Some((2, 30)),
        Some((3, 500)),
        None,
        None,
    ];
    for (i, w) in want.iter().enumerate() {
        if decode_apst_entry(table[i]) != *w {
            return TestResult::Fail("APST table entry wrong");
        }
    }
    if !apste || table[5..].iter().any(|&e| e != 0) {
        return TestResult::Fail("APST enable / tail wrong");
    }
    // Budget 0 disables APST entirely (Linux ps_max_latency_us=0).
    let (off_table, off_apste) = build_apst_table(&psd, 0);
    if off_apste || off_table.iter().any(|&e| e != 0) {
        return TestResult::Fail("APST not disabled at zero budget");
    }
    // Wire form: entry 0 = ITPS 2 | ITPT 30 << 8, little-endian.
    let wire = encode_apst_table(&table);
    if wire[0..8] != encode_apst_entry(2, 30).to_le_bytes() {
        return TestResult::Fail("APST wire encoding wrong");
    }
    // Census pin (#3828): the APSTA gate. Same page with APSTA
    // clear must not enable APST however deep its PSDs go; with
    // APSTA set, configure_apst reproduces the table above.
    let (gated_table, gated_apste) = configure_apst(&id, DEFAULT_PS_MAX_LATENCY_US);
    if !gated_apste || gated_table != table {
        return TestResult::Fail("configure_apst diverged from build_apst_table");
    }
    let mut no_apsta = id;
    no_apsta[APSTA_OFFSET] = 0;
    let (off_table2, off_apste2) = configure_apst(&no_apsta, DEFAULT_PS_MAX_LATENCY_US);
    if off_apste2 || off_table2.iter().any(|&e| e != 0) {
        return TestResult::Fail("APST enabled without APSTA");
    }
    let sqe = set_features_apst(9, true, 0x1000);
    if sqe.cdw10 != FID_AUTO_PST as u32 || sqe.cdw11 != 1 || sqe.prp1 != 0x1000 {
        return TestResult::Fail("Set Features APST SQE wrong");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("drivers/nvme/apst", smoke_nvme_apst_table_build);
