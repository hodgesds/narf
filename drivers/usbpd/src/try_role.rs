// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB-C try-role, dead-battery and Fast Role Swap decisions
//! (#3719 remainder 3; Linux `drivers/usb/typec/tcpm/tcpm.c`
//! `tcpm_set_roles` / try.SNK / try.SRC state machines and
//! `tcpm_pd_dead_battery` handling, USB PD §6.4.1 FRS).
//!
//! Pure decision core: the TCPC layer supplies CC readings
//! and timers, this module owns which role to present next
//! and when to give up, so the policy is fixture-tested
//! without a port controller.

/// Role a dual-role port is currently presenting on CC.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Presenting {
    /// Rp (source advertisement).
    Source,
    /// Rd (sink advertisement).
    Sink,
}

/// Configured port preference (Linux `typec_port_type`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortPreference {
    SourceOnly,
    SinkOnly,
    DualRole,
    /// `try.SNK`: prefer sink, accept source after timeout.
    TrySink,
    /// `try.SRC`: prefer source, accept sink after timeout.
    TrySource,
}

/// CC observation for one decision tick.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CcObservation {
    /// Partner presenting Rd (we can be source).
    pub partner_rd: bool,
    /// Partner presenting Rp (we can be sink).
    pub partner_rp: bool,
    /// Milliseconds since attach detection started.
    pub elapsed_ms: u32,
}

/// Linux try-role timeouts: `PD_T_DRP_TRY` 75..150 ms window;
/// NARF uses the midpoint the tcpm state machine arms.
pub const T_DRP_TRY_MS: u32 = 110;
/// Dead-battery detection window (`PD_T_DB_DETECT`).
pub const T_DB_DETECT_MS: u32 = 500;

/// Decide the next role to present, or `None` to keep the
/// current presentation. `preferred` is the role the port
/// wants; the opposite role is accepted only after the
/// try timeout with no preferred partner.
pub fn next_presentation(
    pref: PortPreference,
    current: Presenting,
    cc: CcObservation,
) -> Option<Presenting> {
    let preferred = match pref {
        PortPreference::SourceOnly => return Some(Presenting::Source),
        PortPreference::SinkOnly => return Some(Presenting::Sink),
        PortPreference::DualRole => {
            // Toggle until a partner resolves the role.
            if cc.partner_rd && !cc.partner_rp {
                return Some(Presenting::Source);
            }
            if cc.partner_rp && !cc.partner_rd {
                return Some(Presenting::Sink);
            }
            return Some(match current {
                Presenting::Source => Presenting::Sink,
                Presenting::Sink => Presenting::Source,
            });
        }
        PortPreference::TrySink => Presenting::Sink,
        PortPreference::TrySource => Presenting::Source,
    };
    let preferred_partner = match preferred {
        Presenting::Sink => cc.partner_rp,
        Presenting::Source => cc.partner_rd,
    };
    if preferred_partner || cc.elapsed_ms < T_DRP_TRY_MS {
        return Some(preferred);
    }
    // Try window expired with only the opposite partner (or
    // none): accept the opposite role.
    Some(match preferred {
        Presenting::Sink => Presenting::Source,
        Presenting::Source => Presenting::Sink,
    })
}

/// Dead-battery state: a sink with a flat battery presents
/// Rd through the dead-battery Rp/Rd toggle until VBUS
/// arrives or the detection window expires.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DeadBattery {
    /// Present Rd, waiting for VBUS.
    PresentingRd,
    /// VBUS seen: charge as a normal sink.
    Charging,
    /// Window expired with no VBUS: stop presenting.
    Expired,
}

pub fn dead_battery_step(vbus_present: bool, elapsed_ms: u32) -> DeadBattery {
    if vbus_present {
        DeadBattery::Charging
    } else if elapsed_ms >= T_DB_DETECT_MS {
        DeadBattery::Expired
    } else {
        DeadBattery::PresentingRd
    }
}

/// Fast Role Swap admission (PD §6.4.1): FRS is only legal
/// for a sink that advertised FRS current in its sink PDOs,
/// with an explicit contract, when VBUS collapses; the new
/// source must raise VBUS within `tSrcFRS` (150 µs..5 ms).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FrsCaps {
    /// Sink PDO FRS-current field (0 = not supported).
    pub frs_current: u8,
    pub explicit_contract: bool,
    /// Partner signalled FR_Swap.
    pub fr_swap_received: bool,
}

pub fn frs_admitted(caps: FrsCaps) -> bool {
    caps.frs_current != 0 && caps.explicit_contract && caps.fr_swap_received
}

/// Cable-current enforcement (#3719 remainder): a contract
/// may not exceed the e-marker cable rating; 3 A cables cap
/// at 60 W-class currents, 5 A cables are required above.
pub fn contract_current_ok(requested_ma: u32, cable_rating_ma: u32) -> bool {
    cable_rating_ma == 0 || requested_ma <= cable_rating_ma
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cc(rd: bool, rp: bool, ms: u32) -> CcObservation {
        CcObservation {
            partner_rd: rd,
            partner_rp: rp,
            elapsed_ms: ms,
        }
    }

    #[test]
    fn try_roles() {
        // try.SNK holds sink inside the window, accepts
        // source after it when only an Rd partner is present.
        assert_eq!(
            next_presentation(
                PortPreference::TrySink,
                Presenting::Sink,
                cc(true, false, 50)
            ),
            Some(Presenting::Sink)
        );
        assert_eq!(
            next_presentation(
                PortPreference::TrySink,
                Presenting::Sink,
                cc(true, false, 200)
            ),
            Some(Presenting::Source)
        );
        // Preferred partner present: never flips.
        assert_eq!(
            next_presentation(
                PortPreference::TrySink,
                Presenting::Sink,
                cc(false, true, 200)
            ),
            Some(Presenting::Sink)
        );
        assert_eq!(
            next_presentation(
                PortPreference::TrySource,
                Presenting::Source,
                cc(false, true, 200)
            ),
            Some(Presenting::Sink)
        );
        // DRP toggles unresolved, resolves on partner.
        assert_eq!(
            next_presentation(
                PortPreference::DualRole,
                Presenting::Source,
                cc(false, false, 0)
            ),
            Some(Presenting::Sink)
        );
        assert_eq!(
            next_presentation(
                PortPreference::DualRole,
                Presenting::Sink,
                cc(true, false, 0)
            ),
            Some(Presenting::Source)
        );
    }

    #[test]
    fn dead_battery_frs_cable() {
        assert_eq!(dead_battery_step(false, 100), DeadBattery::PresentingRd);
        assert_eq!(dead_battery_step(true, 100), DeadBattery::Charging);
        assert_eq!(dead_battery_step(false, 600), DeadBattery::Expired);
        assert!(frs_admitted(FrsCaps {
            frs_current: 1,
            explicit_contract: true,
            fr_swap_received: true
        }));
        assert!(!frs_admitted(FrsCaps {
            frs_current: 0,
            explicit_contract: true,
            fr_swap_received: true
        }));
        assert!(contract_current_ok(3000, 3000));
        assert!(!contract_current_ok(5000, 3000));
        assert!(contract_current_ok(5000, 0));
    }
}
