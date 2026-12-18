// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DFS channel-switch announcement decision (#4071 remainder).
//!
//! Shared CAC/NOP state landed in `reg::dfs`. When radar hits,
//! the AP must vacate: pick a target channel that is usable
//! (not in NOP, CAC satisfied or non-DFS), announce the switch
//! with a CSA element, and keep quiet on the old channel. This
//! module is that decision plus the CSA / Extended CSA element
//! codecs (802.11 element IDs 37 and 60). Wiring it into the AP
//! MLME of each family remains the remainder.

use alloc::vec::Vec;

/// CSA element ID.
pub const EID_CSA: u8 = 37;
/// Extended CSA element ID.
pub const EID_EXT_CSA: u8 = 60;

/// A candidate target channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Center frequency MHz.
    pub center_mhz: u32,
    /// Channel number.
    pub channel: u8,
    /// Operating class (for Extended CSA).
    pub operating_class: u8,
    /// Width MHz.
    pub width_mhz: u32,
    /// Channel requires DFS CAC before use.
    pub dfs: bool,
    /// CAC already completed / channel currently usable.
    pub usable_now: bool,
    /// In non-occupancy period after radar.
    pub in_nop: bool,
}

/// Pick the switch target: prefer a usable non-DFS channel of
/// the same width, then any usable channel, then a DFS channel
/// whose CAC can run (the AP goes quiet meanwhile). NOP channels
/// are never picked. `None` means no legal target: the AP must
/// stop transmitting.
pub fn pick_target(candidates: &[Candidate], width_mhz: u32) -> Option<Candidate> {
    let legal = |c: &Candidate| !c.in_nop;
    candidates
        .iter()
        .find(|c| legal(c) && c.usable_now && !c.dfs && c.width_mhz == width_mhz)
        .or_else(|| {
            candidates
                .iter()
                .find(|c| legal(c) && c.usable_now && !c.dfs)
        })
        .or_else(|| candidates.iter().find(|c| legal(c) && c.usable_now))
        .or_else(|| candidates.iter().find(|c| legal(c) && c.dfs))
        .copied()
}

/// CSA element body: switch mode, new channel, switch count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Csa {
    /// 1 = no further frames until the switch.
    pub switch_mode: u8,
    /// New channel number.
    pub new_channel: u8,
    /// Beacons until the switch (0 = switch immediately).
    pub switch_count: u8,
}

/// Encode a CSA element (ID, length, body).
pub fn encode_csa(csa: &Csa) -> [u8; 5] {
    [
        EID_CSA,
        3,
        csa.switch_mode,
        csa.new_channel,
        csa.switch_count,
    ]
}

/// Decode a CSA element body (without ID/length).
pub fn decode_csa(body: &[u8]) -> Option<Csa> {
    if body.len() != 3 {
        return None;
    }
    Some(Csa {
        switch_mode: body[0],
        new_channel: body[1],
        switch_count: body[2],
    })
}

/// Extended CSA element body: switch mode, new operating class,
/// new channel, switch count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtCsa {
    /// Switch mode, as CSA.
    pub switch_mode: u8,
    /// New operating class.
    pub operating_class: u8,
    /// New channel number.
    pub new_channel: u8,
    /// Beacons until the switch.
    pub switch_count: u8,
}

/// Encode an Extended CSA element.
pub fn encode_ext_csa(csa: &ExtCsa) -> [u8; 6] {
    [
        EID_EXT_CSA,
        4,
        csa.switch_mode,
        csa.operating_class,
        csa.new_channel,
        csa.switch_count,
    ]
}

/// The switch plan for a radar event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchPlan {
    /// Target channel.
    pub target: Candidate,
    /// CSA elements to include in beacons until the switch.
    pub elements: Vec<u8>,
    /// Must the AP run CAC on the target before transmitting?
    pub cac_required: bool,
}

/// Plan the vacate: pick a target and build the announcement.
/// Switch count 5 beacons is the usual Linux/mac80211 choice,
/// giving stations time to follow.
pub fn plan_switch(candidates: &[Candidate], width_mhz: u32) -> Option<SwitchPlan> {
    let target = pick_target(candidates, width_mhz)?;
    let mut elements = Vec::new();
    elements.extend_from_slice(&encode_csa(&Csa {
        switch_mode: 1,
        new_channel: target.channel,
        switch_count: 5,
    }));
    elements.extend_from_slice(&encode_ext_csa(&ExtCsa {
        switch_mode: 1,
        operating_class: target.operating_class,
        new_channel: target.channel,
        switch_count: 5,
    }));
    Some(SwitchPlan {
        cac_required: target.dfs && !target.usable_now,
        target,
        elements,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn cand(channel: u8, dfs: bool, usable: bool, nop: bool) -> Candidate {
        Candidate {
            center_mhz: 5000 + u32::from(channel) * 5,
            channel,
            operating_class: 115,
            width_mhz: 80,
            dfs,
            usable_now: usable,
            in_nop: nop,
        }
    }

    #[test]
    fn target_preference() {
        let cands = vec![
            cand(52, true, true, false),
            cand(36, false, true, false),
            cand(100, true, false, true),
        ];
        assert_eq!(pick_target(&cands, 80).map(|c| c.channel), Some(36));
        let only_dfs = vec![cand(52, true, false, false)];
        assert_eq!(pick_target(&only_dfs, 80).map(|c| c.channel), Some(52));
        let all_nop = vec![cand(100, true, false, true)];
        assert_eq!(pick_target(&all_nop, 80), None);
    }

    #[test]
    fn csa_codecs() {
        let csa = Csa {
            switch_mode: 1,
            new_channel: 36,
            switch_count: 5,
        };
        assert_eq!(encode_csa(&csa), [37, 3, 1, 36, 5]);
        assert_eq!(decode_csa(&[1, 36, 5]), Some(csa));
        assert_eq!(decode_csa(&[1, 36]), None);
        let ext = ExtCsa {
            switch_mode: 1,
            operating_class: 115,
            new_channel: 36,
            switch_count: 5,
        };
        assert_eq!(encode_ext_csa(&ext), [60, 4, 1, 115, 36, 5]);
    }

    #[test]
    fn switch_plan() {
        let cands = vec![cand(52, true, false, false)];
        let plan = plan_switch(&cands, 80).expect("plan");
        assert!(plan.cac_required);
        assert_eq!(plan.elements.len(), 11);
        assert_eq!(plan_switch(&[], 80), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_dfs_csa() -> TestResult {
        let csa = Csa {
            switch_mode: 1,
            new_channel: 36,
            switch_count: 5,
        };
        if decode_csa(&encode_csa(&csa)[2..]) != Some(csa) {
            return TestResult::Fail("CSA codec wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/reg", smoke_dfs_csa);
}
