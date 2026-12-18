// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bluetooth datapath admission for the BT close-out set
//! (#4062 LE Audio ISO, #4063 mesh, #4065 Wi-Fi/BT coex).
//!
//! The engines already exist (`iso`/`iso_conn`/`iso_socket`,
//! `mesh`/`mesh_provisioning` codecs, `coex`/`coex_pta`/
//! `coex_publish`, adv instances, GATT). What was missing is
//! the pump-facing admission that ties them together: when an
//! ISO SDU may move, when a mesh bearer may be offered, and
//! what wifi must do with a coex decision. Decisions here are
//! fail-closed and invent nothing: no vendor coex command
//! bytes, no in-kernel mesh stack grown past the codecs, no
//! ISO settings bits without controller features. Mesh follows
//! the Linux model — provisioning/network/app crypto and
//! relay/friend/LPN live in a BlueZ-style daemon over the
//! kernel adv-instance + GATT substrate; the kernel's whole
//! remainder is that substrate plus bearer admission.

use crate::coex::CoexDecision;
use crate::iso_conn::{settings_bits, IsoFeatures, IsoKind, IsoRegistry, IsoState};

/// ISO connect admission (#4062): a CIS/BIG may only be
/// created in a role the controller actually supports, judged
/// by the same feature facts that drive mgmt settings bits
/// 18-21. Advertising a role the controller lacks would fail
/// every LE Audio setup instead of refusing at admission.
pub fn iso_connect_admitted(features: &IsoFeatures, kind: IsoKind, central: bool) -> bool {
    let bits = settings_bits(features);
    match kind {
        IsoKind::Cis { .. } => {
            if central {
                bits & crate::iso_conn::SETTING_CIS_CENTRAL != 0
            } else {
                bits & crate::iso_conn::SETTING_CIS_PERIPHERAL != 0
            }
        }
        IsoKind::Bis { .. } => {
            if central {
                bits & crate::iso_conn::SETTING_ISO_BROADCASTER != 0
            } else {
                bits & crate::iso_conn::SETTING_ISO_SYNC_RECEIVER != 0
            }
        }
    }
}

/// ISO SDU admission (#4062): data moves only on an established
/// CIS/BIS. Pending (awaiting LE CIS Established / BIG sync)
/// and disconnecting handles refuse, so the pump never queues
/// SDUs onto a stream the controller has not confirmed.
pub fn iso_sdu_admitted(registry: &IsoRegistry, handle: u16) -> bool {
    matches!(
        registry.get(handle),
        Some(connection) if connection.state == IsoState::Established
    )
}

/// Mesh bearer admission (#4063), Linux-parity model: the
/// kernel offers the substrate a mesh daemon needs —
/// advertising instances (PB-ADV bearer), GATT proxy service
/// (PB-GATT bearer) and the mgmt surface to drive them. The
/// mesh stack itself (provisioning crypto, NetKey/AppKey,
/// relay/friend/LPN) is daemon territory, as in BlueZ; the
/// kernel refuses to grow it in-kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshBearer {
    /// Substrate complete: a mesh daemon can run over it.
    DaemonReady,
    /// A named substrate piece is missing; no bearer offered.
    MissingSubstrate,
}

/// Judge mesh substrate completeness from present facts.
pub fn mesh_bearer(adv_instances: bool, gatt_proxy: bool, mgmt_surface: bool) -> MeshBearer {
    if adv_instances && gatt_proxy && mgmt_surface {
        MeshBearer::DaemonReady
    } else {
        MeshBearer::MissingSubstrate
    }
}

/// What wifi must do with a coex arbitration outcome (#4065):
/// the consumer side of the PTA contract. SCO voice holds bulk
/// wifi TX behind the voice slots (latency TX still proceeds),
/// BT data defers wifi scanning, otherwise wifi proceeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiCoexAction {
    /// Proceed normally.
    Proceed,
    /// Do not start an off-channel scan.
    DeferScan,
    /// Hold bulk TX; latency TX may still proceed.
    HoldBulkTx,
}

/// Translate a coex decision into the wifi-side action.
pub fn wifi_coex_action(decision: CoexDecision, latency_tx: bool) -> WifiCoexAction {
    match decision {
        CoexDecision::Proceed => WifiCoexAction::Proceed,
        CoexDecision::DeferScan => WifiCoexAction::DeferScan,
        CoexDecision::YieldToSco => {
            if latency_tx {
                WifiCoexAction::Proceed
            } else {
                WifiCoexAction::HoldBulkTx
            }
        }
    }
}

/// Per-vendor firmware coex commands (#4065) stay gated: they
/// need Daniel's first-combo call (P14s QCNFA765 vs Alder Lake
/// MT7925) and hardware validation. Until both exist the
/// software PTA grant is the whole coex path and no vendor
/// bytes are invented.
pub fn vendor_coex_admitted(combo_call_made: bool, hardware_validated: bool) -> bool {
    combo_call_made && hardware_validated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_admission_requires_features_and_established_state() {
        let features = IsoFeatures {
            cis_central: true,
            ..IsoFeatures::default()
        };
        let cis = IsoKind::Cis {
            cig_id: 0,
            cis_id: 0,
        };
        assert!(iso_connect_admitted(&features, cis, true));
        assert!(!iso_connect_admitted(&features, cis, false));
        assert!(!iso_connect_admitted(
            &features,
            IsoKind::Bis { big_handle: 0 },
            true
        ));
        let mut registry = IsoRegistry::new();
        assert!(registry.add(0x0040, cis));
        assert!(!iso_sdu_admitted(&registry, 0x0040));
        assert!(registry.established(0x0040));
        assert!(iso_sdu_admitted(&registry, 0x0040));
        assert!(registry.disconnecting(0x0040));
        assert!(!iso_sdu_admitted(&registry, 0x0040));
        assert!(!iso_sdu_admitted(&registry, 0x0041));
    }

    #[test]
    fn mesh_and_coex_dispositions() {
        assert_eq!(mesh_bearer(true, true, true), MeshBearer::DaemonReady);
        assert_eq!(mesh_bearer(true, false, true), MeshBearer::MissingSubstrate);
        assert_eq!(
            wifi_coex_action(CoexDecision::YieldToSco, false),
            WifiCoexAction::HoldBulkTx
        );
        assert_eq!(
            wifi_coex_action(CoexDecision::YieldToSco, true),
            WifiCoexAction::Proceed
        );
        assert_eq!(
            wifi_coex_action(CoexDecision::DeferScan, false),
            WifiCoexAction::DeferScan
        );
        assert!(!vendor_coex_admitted(false, true));
        assert!(!vendor_coex_admitted(true, false));
        assert!(vendor_coex_admitted(true, true));
    }
}
