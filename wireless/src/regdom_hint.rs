// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Regulatory hint priority + self-managed domains (#4072).
//!
//! Shared regdom intersection landed. What remains is the hint
//! arbitration around it: which source wins when the user, a
//! Country IE, and a driver EEPROM domain disagree, the custom
//! `98`/`99` alpha2 handling, and per-wiphy self-managed
//! reporting in the GET_REG dump. This module is that decision
//! layer in Linux `net/wireless/reg.c` terms
//! (`regulatory_hint`, `NL80211_REGDOM_SET_BY_*`): user hints
//! outrank country-IE hints, which outrank driver hints, which
//! outrank the world domain; a self-managed wiphy keeps its own
//! domain and reports it as such. Wiring the decision into the
//! shared db and each family remains the #4072 remainder.

/// Where a regulatory hint came from
/// (`enum nl80211_regdom_set_by`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HintSource {
    /// World domain `00` (lowest priority).
    World,
    /// Driver EEPROM/NVM domain (`SET_BY_DRIVER`).
    Driver,
    /// Country IE from an AP (`SET_BY_COUNTRY_IE`).
    CountryIe,
    /// User `iw reg set` (`SET_BY_USER`, highest priority).
    User,
}

impl HintSource {
    /// The nl80211 `regdom_set_by` value.
    pub const fn nl80211_value(self) -> u8 {
        match self {
            HintSource::World => 0,
            HintSource::Driver => 3,
            HintSource::CountryIe => 2,
            HintSource::User => 1,
        }
    }
}

/// One regulatory hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hint {
    /// Two-letter alpha2 (`00` world, `98`/`99` custom).
    pub alpha2: [u8; 2],
    /// Hint source.
    pub source: HintSource,
}

/// Is this a custom driver domain alpha2 (`98`/`99`)? Linux
/// treats these as driver-private domains that must intersect
/// with, never replace, the global domain, and refuses them as
/// Country-IE values.
pub fn is_custom_alpha2(alpha2: [u8; 2]) -> bool {
    alpha2 == *b"98" || alpha2 == *b"99"
}

/// Is this a well-formed alpha2 (two uppercase letters, `00`
/// world, or a custom code)?
pub fn valid_alpha2(alpha2: [u8; 2]) -> bool {
    alpha2 == *b"00" || is_custom_alpha2(alpha2) || alpha2.iter().all(|b| b.is_ascii_uppercase())
}

/// Decide whether `new` replaces `current` as the global domain.
/// Higher-priority sources replace lower ones; a user hint is
/// sticky against country-IE and driver hints; a country-IE
/// hint is dropped on disconnect back to the previous source
/// (modelled by the caller re-offering the driver/world hint).
/// Custom alpha2 from a Country IE is always refused.
pub fn should_replace(current: &Hint, new: &Hint) -> bool {
    if !valid_alpha2(new.alpha2) {
        return false;
    }
    if new.source == HintSource::CountryIe && is_custom_alpha2(new.alpha2) {
        return false;
    }
    new.source > current.source || (new.source == current.source && new.alpha2 != current.alpha2)
}

/// A driver hint for a custom domain does not become the global
/// domain: it intersects. Returns whether the hint should be
/// applied as an intersection rather than a replacement.
pub fn driver_hint_intersects(hint: &Hint) -> bool {
    hint.source == HintSource::Driver && is_custom_alpha2(hint.alpha2)
}

/// GET_REG dump facts for one wiphy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegDumpEntry {
    /// Alpha2 to report.
    pub alpha2: [u8; 2],
    /// `self_managed` flag for the dump.
    pub self_managed: bool,
    /// `regdom_set_by` value to report.
    pub set_by: u8,
}

/// What GET_REG should report for a wiphy: a self-managed wiphy
/// reports its own domain with `self_managed=true`; everyone
/// else reports the global domain.
pub fn dump_entry(global: &Hint, self_managed_domain: Option<[u8; 2]>) -> RegDumpEntry {
    match self_managed_domain {
        Some(alpha2) => RegDumpEntry {
            alpha2,
            self_managed: true,
            set_by: HintSource::Driver.nl80211_value(),
        },
        None => RegDumpEntry {
            alpha2: global.alpha2,
            self_managed: false,
            set_by: global.source.nl80211_value(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hint(alpha2: &[u8; 2], source: HintSource) -> Hint {
        Hint {
            alpha2: *alpha2,
            source,
        }
    }

    #[test]
    fn priority_order() {
        let world = hint(b"00", HintSource::World);
        let driver = hint(b"US", HintSource::Driver);
        let country = hint(b"DE", HintSource::CountryIe);
        let user = hint(b"JP", HintSource::User);
        assert!(should_replace(&world, &driver));
        assert!(should_replace(&driver, &country));
        assert!(should_replace(&country, &user));
        assert!(!should_replace(&user, &country), "user hint is sticky");
        assert!(!should_replace(&user, &driver));
        assert!(should_replace(
            &country,
            &hint(b"FR", HintSource::CountryIe)
        ));
    }

    #[test]
    fn custom_alpha2_rules() {
        assert!(is_custom_alpha2(*b"98"));
        assert!(valid_alpha2(*b"99"));
        assert!(!valid_alpha2(*b"u1"));
        let world = hint(b"00", HintSource::World);
        assert!(
            !should_replace(&world, &hint(b"98", HintSource::CountryIe)),
            "custom domain via Country IE refused"
        );
        assert!(driver_hint_intersects(&hint(b"98", HintSource::Driver)));
        assert!(!driver_hint_intersects(&hint(b"US", HintSource::Driver)));
    }

    #[test]
    fn dump_reporting() {
        let global = hint(b"US", HintSource::User);
        let e = dump_entry(&global, None);
        assert_eq!(e.alpha2, *b"US");
        assert!(!e.self_managed);
        assert_eq!(e.set_by, 1);
        let e = dump_entry(&global, Some(*b"98"));
        assert_eq!(e.alpha2, *b"98");
        assert!(e.self_managed);
        assert_eq!(e.set_by, 3);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_regdom_hint() -> TestResult {
        let user = Hint {
            alpha2: *b"US",
            source: HintSource::User,
        };
        let country = Hint {
            alpha2: *b"DE",
            source: HintSource::CountryIe,
        };
        if should_replace(&user, &country) {
            return TestResult::Fail("country IE replaced user hint");
        }
        TestResult::Pass
    }
    kernel_test_in!("wireless/reg", smoke_regdom_hint);
}
