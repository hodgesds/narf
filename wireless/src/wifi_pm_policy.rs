// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wifi sleep/power-state policy core (#3627 remainder):
//! target-aware WoWLAN arming, wake-reason reporting to
//! cfg80211, rfkill gating before WoW, and module-owned
//! radio quiesce admission. Linux tiebreakers:
//! `cfg80211` freeze (S4) does not arm WoW, a soft-blocked
//! rfkill state refuses WoW arming, and the wake reason is
//! reported via `cfg80211_report_wowlan_wakeup`.

/// System sleep target (Linux `pm_message_t` classes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SleepTarget {
    /// s2idle / freeze-to-idle.
    S2Idle,
    /// Suspend to RAM.
    S3,
    /// Hibernate: freeze phase then power off.
    S4Freeze,
    /// Runtime suspend of one function.
    Runtime,
}

/// Whether WoWLAN may arm for this target. Linux arms WoW
/// for s2idle/S3, never for the S4 freeze phase (the image
/// must not be woken by the radio it froze), and runtime
/// suspend uses direct-complete instead of WoW.
pub fn wow_arm_allowed(
    target: SleepTarget,
    wow_configured: bool,
    rfkill_soft_blocked: bool,
) -> bool {
    wow_configured
        && !rfkill_soft_blocked
        && matches!(target, SleepTarget::S2Idle | SleepTarget::S3)
}

/// Wake reason reported to cfg80211/userspace
/// (`NL80211_WOWLAN_TRIG_*` classes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WakeReason {
    MagicPacket,
    Disconnect,
    GtkRekeyFailure,
    EapIdentityRequest,
    FourWayHandshake,
    RfkillRelease,
    TcpConnection,
    PatternMatch,
    Unknown,
}

/// Map a driver wake-reason code (family-local) through a
/// translation table to the cfg80211 class; unmapped codes
/// report `Unknown`, never a fabricated trigger.
pub fn translate_wake_reason(code: u32, table: &[(u32, WakeReason)]) -> WakeReason {
    table
        .iter()
        .find(|(c, _)| *c == code)
        .map_or(WakeReason::Unknown, |(_, r)| *r)
}

/// Module-owned radio quiesce admission (#3627 gap 2): a
/// `.ko`-owned radio must stop DMA/firmware before S3; when
/// the module exposes no PM hook the sleep is refused
/// rather than leaving the radio live across suspend
/// (Linux refuses via `dev_pm_ops` absence on the bus).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QuiesceDecision {
    /// Built-in driver with a suspend hook.
    Quiesce,
    /// Module driver with a KABI PM hook.
    QuiesceViaKabi,
    /// No hook: refuse the sleep transition.
    RefuseSleep,
    /// Radio already stopped (rfkill hard block / unbound).
    AlreadyStopped,
}

pub fn quiesce_decision(
    module_owned: bool,
    has_pm_hook: bool,
    radio_stopped: bool,
) -> QuiesceDecision {
    if radio_stopped {
        return QuiesceDecision::AlreadyStopped;
    }
    match (module_owned, has_pm_hook) {
        (false, true) => QuiesceDecision::Quiesce,
        (true, true) => QuiesceDecision::QuiesceViaKabi,
        (_, false) => QuiesceDecision::RefuseSleep,
    }
}

/// rtl8xxxu-style USB radio sleep decision (#3627 gap 3):
/// USB wifi with no system-sleep hook must disconnect and
/// re-enumerate cleanly; persisting association state
/// across re-enumeration is refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UsbWifiSleep {
    /// Driver has a suspend hook: keep the device.
    SuspendInPlace,
    /// No hook: unregister, drop association, re-enumerate.
    DisconnectReenumerate,
}

pub fn usb_wifi_sleep(has_suspend_hook: bool) -> UsbWifiSleep {
    if has_suspend_hook {
        UsbWifiSleep::SuspendInPlace
    } else {
        UsbWifiSleep::DisconnectReenumerate
    }
}

/// Runtime-PM direct-complete admission (#3627 gap 7): a
/// function already runtime-suspended with WoW armed and
/// no wake pending may direct-complete system suspend
/// (Linux `dev_pm_direct_complete`).
pub fn direct_complete_ok(
    runtime_suspended: bool,
    wow_armed: bool,
    wake_pending: bool,
    target: SleepTarget,
) -> bool {
    runtime_suspended && wow_armed && !wake_pending && target != SleepTarget::S4Freeze
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wow_target_and_rfkill() {
        assert!(wow_arm_allowed(SleepTarget::S3, true, false));
        assert!(wow_arm_allowed(SleepTarget::S2Idle, true, false));
        assert!(!wow_arm_allowed(SleepTarget::S4Freeze, true, false));
        assert!(!wow_arm_allowed(SleepTarget::Runtime, true, false));
        assert!(!wow_arm_allowed(SleepTarget::S3, true, true));
        assert!(!wow_arm_allowed(SleepTarget::S3, false, false));
    }

    #[test]
    fn wake_reason_and_quiesce() {
        let table = [(1, WakeReason::MagicPacket), (2, WakeReason::Disconnect)];
        assert_eq!(translate_wake_reason(1, &table), WakeReason::MagicPacket);
        assert_eq!(translate_wake_reason(99, &table), WakeReason::Unknown);
        assert_eq!(
            quiesce_decision(true, false, false),
            QuiesceDecision::RefuseSleep
        );
        assert_eq!(
            quiesce_decision(true, true, false),
            QuiesceDecision::QuiesceViaKabi
        );
        assert_eq!(
            quiesce_decision(false, false, true),
            QuiesceDecision::AlreadyStopped
        );
        assert_eq!(usb_wifi_sleep(false), UsbWifiSleep::DisconnectReenumerate);
        assert!(direct_complete_ok(true, true, false, SleepTarget::S3));
        assert!(!direct_complete_ok(true, true, true, SleepTarget::S3));
    }
}
