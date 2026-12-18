// SPDX-License-Identifier: GPL-2.0-or-later AND BSD-3-Clause-Clear
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Linux sources for portions of this file:
// - drivers/net/wireless/ath/ath12k/pci.c (BSD-3-Clause-Clear)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/ath/ath12k/pci.c
//   Original authors: Qualcomm Technologies, Inc. and/or its subsidiaries.
// - drivers/net/wireless/ath/ath12k/hw.c (BSD-3-Clause-Clear)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/ath/ath12k/hw.c
//   Original authors: Qualcomm Technologies, Inc. and/or its subsidiaries.
// Modified for NARF. Attribution updated 2026-12-14.
// License texts are in the repository LICENSES directory. See LICENSES.md.

//! Per-chip hardware-revision tags.
//!
//! Mirrors the PCI half of `enum ath12k_hw_rev` in Linux's
//! `drivers/net/wireless/ath/ath12k/hw.h` and the `fw.dir` fields of
//! `ath12k_hw_params` in `hw.c`. This slice carries ids and tags
//! only: no register offsets, window geometry or per-chip parameter
//! tables land until the slices that consume them, grounded in the
//! Linux source they mirror.

#![allow(dead_code)]

/// Qualcomm PCI vendor id used by all ath12k parts.
pub const QCOM_VENDOR: u16 = 0x17cb;

// ── PCI device IDs ────────────────────────────────────────────────
// Exactly Linux's `ath12k_pci_id_table`
// (`drivers/net/wireless/ath/ath12k/pci.c`). The ath11k ids
// (`17cb:1101` QCA6390, `17cb:1103` WCN6855, `17cb:1104` QCN9074)
// belong to ath11k, which shares none of ath12k's HAL/DP layout.
pub const ATH12K_DEV_WCN7850: u16 = 0x1107;
pub const ATH12K_DEV_QCN9274: u16 = 0x1109;

/// Hardware revision tag — will drive per-chip register/MHI/DP
/// config as those slices land. Linux `enum ath12k_hw_rev`: the PCI
/// parts, plus `Unknown` for a stepping probe rejects. The default
/// revision per PCI id is the one Linux's `ath12k_hw_params` entry
/// for the part names; refining it from the silicon version
/// registers is a later slice.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HwRev {
    Wcn7850Hw20,
    Qcn9274Hw20,
    Unknown,
}

impl HwRev {
    pub fn name(self) -> &'static str {
        match self {
            HwRev::Wcn7850Hw20 => "WCN7850 HW2.0",
            HwRev::Qcn9274Hw20 => "QCN9274 HW2.0",
            HwRev::Unknown => "ath12k unknown",
        }
    }

    /// Firmware directory under `ath12k/` — `hw_params.fw.dir` in
    /// Linux `drivers/net/wireless/ath/ath12k/hw.c`
    /// (`ath12k_hw_params`). `None` for `Unknown`. Recorded for the
    /// firmware slice; nothing loads firmware yet.
    pub fn fw_dir(self) -> Option<&'static str> {
        Some(match self {
            HwRev::Wcn7850Hw20 => "WCN7850/hw2.0",
            HwRev::Qcn9274Hw20 => "QCN9274/hw2.0",
            HwRev::Unknown => return None,
        })
    }
}

/// Per-PCI-ID descriptor — display name + default `HwRev`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChipInfo {
    pub vid: u16,
    pub did: u16,
    pub display_name: &'static str,
    pub default_hw_rev: HwRev,
}

/// Match a PCI vendor/device pair to a ChipInfo entry. Returns
/// `None` if not an ath12k part.
pub fn chip_for_pci_id(vid: u16, did: u16) -> Option<ChipInfo> {
    if vid != QCOM_VENDOR {
        return None;
    }
    Some(match did {
        ATH12K_DEV_WCN7850 => ChipInfo {
            vid,
            did,
            display_name: "WCN7850",
            default_hw_rev: HwRev::Wcn7850Hw20,
        },
        ATH12K_DEV_QCN9274 => ChipInfo {
            vid,
            did,
            display_name: "QCN9274",
            default_hw_rev: HwRev::Qcn9274Hw20,
        },
        _ => return None,
    })
}

/// Bare PCI ID table used to register matches.
pub const ALL_DEV_IDS: &[u16] = &[ATH12K_DEV_WCN7850, ATH12K_DEV_QCN9274];

/// Per-PCI-ID match name. The PCI driver-match registry is keyed
/// by `name`, so each entry needs its own — collapsing them all to
/// `"ath12k"` would silently de-dup down to one entry.
pub const fn name_for(did: u16) -> &'static str {
    match did {
        ATH12K_DEV_WCN7850 => "ath12k-wcn7850",
        ATH12K_DEV_QCN9274 => "ath12k-qcn9274",
        _ => "ath12k",
    }
}

/// Invariant gate for transcribed ath12k hw_params: ring sizes must be non-
/// zero powers of two, at least one copy-engine and MAC/PHY pair must
/// exist, and MAC count may not exceed PHY count. Admission stays park-and-
/// refuse; this only stops a bad transcription from reaching probe.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ath12kHwParamsInput {
    /// rx ring size.
    pub rx_ring_size: u32,
    /// tx ring size.
    pub tx_ring_size: u32,
    /// ce count.
    pub ce_count: u32,
    /// mac count.
    pub mac_count: u32,
    /// phy count.
    pub phy_count: u32,
}

/// Outcome of the hw_params invariant validation core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ath12kHwParamsDecision {
    /// Accept.
    Accept,
    /// RefuseZero.
    RefuseZero,
    /// RefuseRingSize.
    RefuseRingSize,
    /// RefuseTopology.
    RefuseTopology,
}

/// Decide the ath12k hw params outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_ath12k_hw_params(input: Ath12kHwParamsInput) -> Ath12kHwParamsDecision {
    if input.rx_ring_size == 0 || input.tx_ring_size == 0 || input.ce_count == 0 {
        return Ath12kHwParamsDecision::RefuseZero;
    }
    if !input.rx_ring_size.is_power_of_two() || !input.tx_ring_size.is_power_of_two() {
        return Ath12kHwParamsDecision::RefuseRingSize;
    }
    if input.mac_count == 0 || input.phy_count == 0 || input.mac_count > input.phy_count {
        return Ath12kHwParamsDecision::RefuseTopology;
    }
    Ath12kHwParamsDecision::Accept
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn ath12k_hw_params_decision_code(decision: Ath12kHwParamsDecision) -> u32 {
    match decision {
        Ath12kHwParamsDecision::Accept => 0,
        Ath12kHwParamsDecision::RefuseZero => 1,
        Ath12kHwParamsDecision::RefuseRingSize => 2,
        Ath12kHwParamsDecision::RefuseTopology => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn ath12k_hw_params_is_refusal(decision: Ath12kHwParamsDecision) -> bool {
    matches!(
        decision,
        Ath12kHwParamsDecision::RefuseZero
            | Ath12kHwParamsDecision::RefuseRingSize
            | Ath12kHwParamsDecision::RefuseTopology
    )
}

#[cfg(test)]
mod ath12k_hw_params_wave3700_tests {
    use super::*;

    #[test]
    fn ath12k_hw_params_decision_table() {
        assert_eq!(
            decide_ath12k_hw_params(Ath12kHwParamsInput {
                rx_ring_size: 0,
                tx_ring_size: 512,
                ce_count: 8,
                mac_count: 1,
                phy_count: 1
            }),
            Ath12kHwParamsDecision::RefuseZero
        );
        assert_eq!(
            decide_ath12k_hw_params(Ath12kHwParamsInput {
                rx_ring_size: 1000,
                tx_ring_size: 512,
                ce_count: 8,
                mac_count: 1,
                phy_count: 1
            }),
            Ath12kHwParamsDecision::RefuseRingSize
        );
        assert_eq!(
            decide_ath12k_hw_params(Ath12kHwParamsInput {
                rx_ring_size: 2048,
                tx_ring_size: 512,
                ce_count: 8,
                mac_count: 3,
                phy_count: 2
            }),
            Ath12kHwParamsDecision::RefuseTopology
        );
        assert_eq!(
            decide_ath12k_hw_params(Ath12kHwParamsInput {
                rx_ring_size: 2048,
                tx_ring_size: 512,
                ce_count: 8,
                mac_count: 2,
                phy_count: 2
            }),
            Ath12kHwParamsDecision::Accept
        );
        assert_eq!(
            ath12k_hw_params_decision_code(Ath12kHwParamsDecision::Accept),
            0
        );
        assert!(ath12k_hw_params_is_refusal(
            Ath12kHwParamsDecision::RefuseZero
        ));
    }
}
