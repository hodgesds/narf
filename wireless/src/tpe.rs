// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! 6 GHz transmit-power envelope (PSD → EIRP) math (#4073).
//!
//! Per-width PSD/TPE is parsed in the shared txpower code but
//! consumed by only two families; the rest need the same
//! conversion to admit a channel width under a PSD limit. This
//! module is that conversion in fixed-point centi-dB:
//! `EIRP = PSD + 10·log10(width_MHz)`, the per-width table for
//! 20/40/80/160/320 MHz, and the admission decision against a
//! regulatory EIRP cap. AFC authorization and the remaining
//! families' AUTO_BW span checks remain the #4073 remainder.

/// Channel widths the 6 GHz rules price, in MHz.
pub const WIDTHS_MHZ: [u32; 5] = [20, 40, 80, 160, 320];

/// `10·log10(width)` in centi-dB for the standard widths.
/// 10·log10(20)=13.01 dB, doubling adds 3.01 dB each step.
pub fn width_gain_centidb(width_mhz: u32) -> Option<i32> {
    match width_mhz {
        20 => Some(1301),
        40 => Some(1602),
        80 => Some(1903),
        160 => Some(2204),
        320 => Some(2505),
        _ => None,
    }
}

/// EIRP limit in centi-dBm from a PSD limit in centi-dBm/MHz at
/// a channel width.
pub fn eirp_from_psd_centidbm(psd_centidbm_per_mhz: i32, width_mhz: u32) -> Option<i32> {
    Some(psd_centidbm_per_mhz + width_gain_centidb(width_mhz)?)
}

/// The binding EIRP cap at a width: the lesser of the PSD-derived
/// cap and the flat regulatory EIRP cap, when both apply.
pub fn binding_cap_centidbm(
    psd_centidbm_per_mhz: Option<i32>,
    flat_cap_centidbm: Option<i32>,
    width_mhz: u32,
) -> Option<i32> {
    match (psd_centidbm_per_mhz, flat_cap_centidbm) {
        (Some(psd), Some(flat)) => Some(eirp_from_psd_centidbm(psd, width_mhz)?.min(flat)),
        (Some(psd), None) => eirp_from_psd_centidbm(psd, width_mhz),
        (None, Some(flat)) => Some(flat),
        (None, None) => None,
    }
}

/// 6 GHz power type (from the regulatory rule / AP TPE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerType {
    /// Low-power indoor.
    Lpi,
    /// Standard power (AFC-authorized).
    Standard,
    /// Very low power.
    Vlp,
}

/// Admission facts for one 6 GHz channel attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    /// Power type the rule/AP declares.
    pub power_type: PowerType,
    /// The rule forbids standard-power operation
    /// (`NO_6GHZ_AFC` in driver-domain terms).
    pub no_afc: bool,
    /// The rule forbids VLP client operation.
    pub no_vlp_client: bool,
    /// We are a client (station), not an AP.
    pub is_client: bool,
    /// AFC authorization is held for this channel/power.
    pub afc_authorized: bool,
}

/// May we operate under these facts? Standard power requires AFC
/// authorization and a rule that permits it; VLP client requires
/// the rule to allow it; LPI is indoor-only by declaration and
/// needs no AFC.
pub fn admit(facts: &Admission) -> bool {
    match facts.power_type {
        PowerType::Lpi => true,
        PowerType::Standard => facts.afc_authorized && !facts.no_afc,
        PowerType::Vlp => !(facts.is_client && facts.no_vlp_client),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psd_to_eirp() {
        // US LPI PSD -1 dBm/MHz: 20 MHz -> 12.01 dBm EIRP,
        // 160 MHz -> 21.04 dBm (before the flat cap).
        assert_eq!(eirp_from_psd_centidbm(-100, 20), Some(1201));
        assert_eq!(eirp_from_psd_centidbm(-100, 160), Some(2104));
        assert_eq!(eirp_from_psd_centidbm(-100, 30), None);
    }

    #[test]
    fn binding_cap_is_the_lesser() {
        // PSD cap 2104 vs flat cap 2400 (24 dBm): PSD binds.
        assert_eq!(
            binding_cap_centidbm(Some(-100), Some(2400), 160),
            Some(2104)
        );
        // Flat cap 2000 binds instead.
        assert_eq!(
            binding_cap_centidbm(Some(-100), Some(2000), 160),
            Some(2000)
        );
        assert_eq!(binding_cap_centidbm(None, Some(2000), 160), Some(2000));
        assert_eq!(binding_cap_centidbm(None, None, 160), None);
    }

    #[test]
    fn power_type_admission() {
        let base = Admission {
            power_type: PowerType::Lpi,
            no_afc: false,
            no_vlp_client: false,
            is_client: true,
            afc_authorized: false,
        };
        assert!(admit(&base));
        let sp = Admission {
            power_type: PowerType::Standard,
            ..base
        };
        assert!(!admit(&sp), "standard power without AFC");
        assert!(admit(&Admission {
            afc_authorized: true,
            ..sp
        }));
        assert!(!admit(&Admission {
            afc_authorized: true,
            no_afc: true,
            ..sp
        }));
        let vlp = Admission {
            power_type: PowerType::Vlp,
            no_vlp_client: true,
            ..base
        };
        assert!(!admit(&vlp));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_tpe() -> TestResult {
        if eirp_from_psd_centidbm(-100, 80) != Some(1803) {
            return TestResult::Fail("PSD to EIRP conversion wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/reg", smoke_tpe);
}
