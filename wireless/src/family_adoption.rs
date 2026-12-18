// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-family adoption registry + remainder admission decisions
//! for the wifi close-out set (#3721, #3754, #3986, #4066,
//! #4067, #4068, #4069, #4070, #4071, #4072, #4073, #4096).
//!
//! The shared engines already exist (`modes`, `roam`, `twt`,
//! `reg`, `tpe`, `tim`, `p2p_ie`, `ftie`); what was missing is
//! one place that records, per family, which of those engines
//! the family's datapath actually carries, so advertisement,
//! DFS AP admission, 6 GHz span consumption, TWT/EHT admission
//! and the ath11k/ath12k/mt76 tracker remainders all judge from
//! the same facts instead of each family re-deriving them.
//! Facts below are the 2026-12-16 audit (tip fc9ce1ab) updated
//! for slices merged since: a capability is `true` only where
//! a working datapath exists today. Everything else refuses by
//! name through `modes::admit_mode` / the decisions here —
//! nothing is advertised on the strength of a codec alone, no
//! vendor/firmware constants are invented, and hardware-gated
//! legs (P14s poll capture, live BE profile, AFC authorization)
//! stay explicit inputs rather than assumed facts.

use crate::iface::WirelessModes;
use crate::modes::{admit_mode, advertised_modes, ModeCaps, ModeRefusal};

/// Wifi driver families in tree, plus the two admission-only
/// programmes (ath12k, mt7996) whose probes park-and-refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// Atheros softMAC (ath9k).
    Ath9k,
    /// Atheros FullMAC gen1 (ath10k).
    Ath10k,
    /// Atheros FullMAC gen2 (ath11k, P14s QCNFA765).
    Ath11k,
    /// Atheros Wi-Fi 7 (ath12k): admission crate only (#3721).
    Ath12k,
    /// Broadcom FullMAC (brcmfmac / cyw43439).
    Brcm,
    /// Intel (iwlwifi).
    Iwlwifi,
    /// MediaTek connac (mt76: MT7921/MT7922/MT7925).
    Mt76,
    /// MediaTek Wi-Fi 7 AP (mt7996): admission only (#3754).
    Mt7996,
    /// Realtek rtlwifi (PCIe softMAC).
    Rtlwifi,
    /// Realtek rtl8xxxu (USB softMAC).
    Rtl8xxxu,
    /// Realtek rtw88.
    Rtw88,
    /// Realtek rtw89 (incl. RTL8922A EHT caps, #4067).
    Rtw89,
}

/// Mode datapath facts per family (#4068/#4069/#4070 audit).
/// AP/P2P/roam are `false` exactly where the audit found them
/// absent; rtw89 has AP+station vifs but no P2P negotiation.
pub const fn family_caps(family: Family) -> ModeCaps {
    match family {
        Family::Ath9k | Family::Rtlwifi | Family::Rtl8xxxu | Family::Rtw88 => ModeCaps {
            station: true,
            ap: false,
            monitor: true,
            p2p: false,
            roam: false,
            adhoc: false,
        },
        Family::Ath10k => ModeCaps {
            station: true,
            ap: true,
            monitor: true,
            p2p: true,
            roam: false,
            adhoc: false,
        },
        Family::Ath11k | Family::Iwlwifi | Family::Mt76 => ModeCaps {
            station: true,
            ap: true,
            monitor: true,
            p2p: true,
            roam: true,
            adhoc: false,
        },
        // Firmware roaming with cfg80211_roamed reporting.
        Family::Brcm => ModeCaps {
            station: true,
            ap: true,
            monitor: false,
            p2p: true,
            roam: true,
            adhoc: false,
        },
        Family::Rtw89 => ModeCaps {
            station: true,
            ap: true,
            monitor: true,
            p2p: false,
            roam: false,
            adhoc: false,
        },
        // Admission only: no station datapath to advertise.
        Family::Ath12k | Family::Mt7996 => ModeCaps {
            station: false,
            ap: false,
            monitor: false,
            p2p: false,
            roam: false,
            adhoc: false,
        },
    }
}

/// Modes `family` may honestly advertise today.
pub fn family_advertised_modes(family: Family) -> WirelessModes {
    advertised_modes(&family_caps(family))
}

/// Admit a requested mode for `family`, refusing by name.
pub fn family_admit_mode(family: Family, mode: WirelessModes) -> Result<(), ModeRefusal> {
    admit_mode(&family_caps(family), mode)
}

/// Regulatory adoption facts per family (#4071/#4072/#4073).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegAdoption {
    /// Family can run radar detection for DFS AP/host TX.
    /// Only ath11k today; the rest refuse DFS AP fail-closed
    /// against the shared CAC/NOP state in `reg`.
    pub dfs_radar_detect: bool,
    /// Family keeps a factory/firmware domain that must be
    /// intersected with the global domain (`reg::hint_driver`)
    /// and reported self-managed in GET_REG.
    pub self_managed_domain: bool,
    /// Family consumes the shared 6 GHz span/TPE admission
    /// (`reg::admit_6ghz_span`) on its association path.
    pub span_6ghz_consumer: bool,
}

/// Regulatory adoption facts per family.
pub const fn reg_adoption(family: Family) -> RegAdoption {
    match family {
        Family::Ath11k => RegAdoption {
            dfs_radar_detect: true,
            self_managed_domain: true,
            span_6ghz_consumer: true,
        },
        Family::Iwlwifi => RegAdoption {
            dfs_radar_detect: false,
            self_managed_domain: true,
            span_6ghz_consumer: true,
        },
        Family::Mt76 => RegAdoption {
            dfs_radar_detect: false,
            self_managed_domain: false,
            span_6ghz_consumer: true,
        },
        _ => RegAdoption {
            dfs_radar_detect: false,
            self_managed_domain: false,
            span_6ghz_consumer: false,
        },
    }
}

/// DFS AP/host-TX admission (#4071): the shared CAC/NOP state
/// must judge the channel usable *and* the family must be able
/// to detect radar on it. Fail-closed for every family but
/// ath11k, matching Linux mac80211 refusing DFS AP without a
/// radar-detect path.
pub fn dfs_ap_admitted(family: Family, cac_usable: bool) -> bool {
    cac_usable && reg_adoption(family).dfs_radar_detect
}

/// TWT admission (#4066): the agreement engine (`twt`) and
/// broadcast admission exist, but no family may advertise
/// TWT_REQ/BCAST_TWT until its own wake scheduling exists.
/// All three facts are required; today no station profile sets
/// either bit, so this refuses everywhere — refuse-honest, not
/// an overclaim.
pub fn twt_admitted(twt_req: bool, bcast_twt: bool, driver_wake_scheduling: bool) -> bool {
    twt_req && bcast_twt && driver_wake_scheduling
}

/// EHT association admission (#4067): rtw89's `eht_cap` output
/// converts to core `LocalEht` verbatim, but advertisement is
/// gated on a live BE station profile; without it association
/// negotiates HE at most. Other EHT families (iwlwifi, mt76)
/// already wire `with_eht` and are not gated here.
pub fn eht_admitted(family: Family, live_be_profile: bool) -> bool {
    match family {
        Family::Rtw89 => live_be_profile,
        Family::Iwlwifi | Family::Mt76 => true,
        _ => false,
    }
}

/// ath11k refill-retry re-arm decision (#4096): after WoW/M3
/// resume, a retry cancelled at M3 entry is re-armed only when
/// the ring is still underfilled *and* firmware ring-pointer
/// preservation across M3 is established for the part. Without
/// that grounding the ring relies on reap-path replenish —
/// re-arming on a guess could double-post buffers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefillRearm {
    /// Re-arm the refill-retry deadline on resume.
    Rearm,
    /// Leave replenish to the reap path.
    ReapOnly,
}

/// Decide the WoW-resume refill re-arm from established facts.
pub fn refill_rearm(ring_underfilled: bool, fw_pointers_preserved: bool) -> RefillRearm {
    if ring_underfilled && fw_pointers_preserved {
        RefillRearm::Rearm
    } else {
        RefillRearm::ReapOnly
    }
}

/// DMA allocation failure injection seam (#4096 item 3): the DP
/// fixture rig arms this to drive the allocation-failure branch
/// of refill replenish deterministically instead of only
/// arming the retry deadline directly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocFailInjector {
    /// Remaining allocations to fail.
    pub fail_next: u32,
}

impl AllocFailInjector {
    /// Injector that fails the next `count` allocations.
    pub const fn new(count: u32) -> Self {
        Self { fail_next: count }
    }

    /// Whether this allocation attempt must fail; consumes one
    /// armed failure. Disarmed injectors never fail an alloc.
    pub fn should_fail(&mut self) -> bool {
        if self.fail_next == 0 {
            false
        } else {
            self.fail_next -= 1;
            true
        }
    }
}

/// iwlwifi fixture DMA peak demand (#3986): one device pins
/// `queues` RX queues of `queue_pages` pages each (Qu ~2,053,
/// Bz ~8,231 pages/queue at audit). Peak-shaped exhaustion —
/// not a leak — is what skipped 208 tests in the aarch64
/// drivers-wireless group boot.
pub const fn fixture_peak_pages(queue_pages: u64, queues: u64, devices: u64) -> u64 {
    queue_pages * queues * devices
}

/// Fixture DMA admission (#3986): admit a fixture device only
/// when its peak demand fits the free-frame budget with
/// `reserve_pages` kept for the rest of the group boot, so a
/// fixture skips by decision up front instead of exhausting
/// coherent DMA partway through the boot. Pool sizing itself
/// is not invented here.
pub fn fixture_dma_admitted(
    free_pages: u64,
    queue_pages: u64,
    queues: u64,
    devices: u64,
    reserve_pages: u64,
) -> bool {
    fixture_peak_pages(queue_pages, queues, devices) + reserve_pages <= free_pages
}

/// ath11k poll-fallback gating (#3721 slice 6): the all-group /
/// all-CE poll fallback runs when work is pending or scheduled,
/// or when the timed fallback sweep is due — not every pass.
/// The timed sweep stays because TX moderation batch (256)
/// exceeds the TX in-flight cap (128), making completion IRQs
/// timer-bound until that coupling is decided with P14s data.
pub fn poll_fallback_due(
    pending: bool,
    scheduled: bool,
    ms_since_poll: u64,
    fallback_ms: u64,
) -> bool {
    pending || scheduled || ms_since_poll >= fallback_ms
}

/// Whether TX moderation can starve completions (#3721): a
/// moderation batch larger than the in-flight cap means the
/// completion IRQ threshold is never reached by traffic alone.
pub const fn tx_moderation_timer_bound(moderation_batch: u32, inflight_cap: u32) -> bool {
    moderation_batch > inflight_cap
}

/// Admission-only programme disposition (#3721 ath12k, #3754
/// mt7996): probe parks-and-refuses, no modes advertised, until
/// DMA/MCU/datapath slices land. `true` for the two admission
/// families; every other family has a live station datapath.
pub const fn admission_only(family: Family) -> bool {
    matches!(family, Family::Ath12k | Family::Mt7996)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_modes_refuse_by_name() {
        for family in [
            Family::Ath9k,
            Family::Rtlwifi,
            Family::Rtl8xxxu,
            Family::Rtw88,
        ] {
            assert_eq!(
                family_admit_mode(family, WirelessModes::AP),
                Err(ModeRefusal::ApDatapath)
            );
            assert_eq!(
                family_admit_mode(family, WirelessModes::P2P),
                Err(ModeRefusal::P2pDatapath)
            );
            assert!(family_advertised_modes(family).contains(WirelessModes::STATION));
            assert!(!family_advertised_modes(family).contains(WirelessModes::AP));
        }
        // rtw89: AP vifs exist, P2P negotiation is the gap.
        assert_eq!(family_admit_mode(Family::Rtw89, WirelessModes::AP), Ok(()));
        assert_eq!(
            family_admit_mode(Family::Rtw89, WirelessModes::P2P),
            Err(ModeRefusal::P2pDatapath)
        );
        // Admission-only families advertise nothing.
        for family in [Family::Ath12k, Family::Mt7996] {
            assert!(admission_only(family));
            assert_eq!(family_advertised_modes(family), WirelessModes::empty());
        }
    }

    #[test]
    fn reg_and_feature_admission_fail_closed() {
        assert!(dfs_ap_admitted(Family::Ath11k, true));
        assert!(!dfs_ap_admitted(Family::Ath11k, false));
        assert!(!dfs_ap_admitted(Family::Mt76, true));
        assert!(reg_adoption(Family::Iwlwifi).self_managed_domain);
        assert!(!twt_admitted(true, true, false));
        assert!(twt_admitted(true, true, true));
        assert!(!eht_admitted(Family::Rtw89, false));
        assert!(eht_admitted(Family::Rtw89, true));
        assert!(!eht_admitted(Family::Ath9k, true));
    }

    #[test]
    fn ath11k_and_fixture_decisions() {
        assert_eq!(refill_rearm(true, true), RefillRearm::Rearm);
        assert_eq!(refill_rearm(true, false), RefillRearm::ReapOnly);
        assert_eq!(refill_rearm(false, true), RefillRearm::ReapOnly);
        let mut injector = AllocFailInjector::new(2);
        assert!(injector.should_fail());
        assert!(injector.should_fail());
        assert!(!injector.should_fail());
        // Bz fixture: 8,231 pages x 3 queues x 1 device.
        assert_eq!(fixture_peak_pages(8_231, 3, 1), 24_693);
        assert!(fixture_dma_admitted(160_000, 8_231, 3, 1, 1_024));
        assert!(!fixture_dma_admitted(20_000, 8_231, 3, 1, 1_024));
        assert!(poll_fallback_due(true, false, 0, 50));
        assert!(poll_fallback_due(false, false, 50, 50));
        assert!(!poll_fallback_due(false, false, 10, 50));
        assert!(tx_moderation_timer_bound(256, 128));
        assert!(!tx_moderation_timer_bound(64, 128));
    }
}
