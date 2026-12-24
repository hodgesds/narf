// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! WPS PBC/PIN trigger admission window (Refs #2987).
//!
//! Push-button enrolment is a timed window: the user presses
//! the button (or starts PIN entry), the station has the WPS
//! walk time (two minutes) to find a selected registrar and
//! complete the exchange, and — the security-critical rule —
//! if *two* registrars are selected for PBC in the window,
//! enrolment must abort with a session overlap error rather
//! than enrol with whichever answered first. NARF has no
//! PBC/PIN trigger at all; the window logic is the part that
//! makes PBC safe to expose.
//!
//! This module is the window state machine, pure and
//! clock-driven: trigger admission, registrar sightings,
//! overlap detection, expiry, and completion. The supplicant
//! wiring slice drives scans and the exchange; it cannot
//! enrol outside the window or through an overlap.

/// WPS walk time: PBC window length in milliseconds.
pub const PBC_WALK_TIME_MS: u64 = 120_000;
/// PIN entry window: longer, the user is typing.
pub const PIN_WINDOW_MS: u64 = 300_000;

/// Enrolment trigger kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TriggerKind {
    /// Push-button.
    Pbc,
    /// PIN entry.
    Pin,
}

impl TriggerKind {
    /// Window length for this trigger.
    pub const fn window_ms(self) -> u64 {
        match self {
            Self::Pbc => PBC_WALK_TIME_MS,
            Self::Pin => PIN_WINDOW_MS,
        }
    }
}

/// Window state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowState {
    /// No window open.
    Idle,
    /// Window open, scanning for a selected registrar.
    Scanning,
    /// Exactly one registrar sighted; exchange may proceed.
    RegistrarFound,
    /// Two or more PBC registrars sighted: overlap, abort.
    Overlap,
    /// Exchange in progress with the chosen registrar.
    Exchanging,
    /// Window expired without enrolment.
    Expired,
    /// Enrolment completed.
    Done,
}

/// Why a trigger was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerError {
    /// A window is already open; a second trigger does not
    /// extend it (extending PBC windows is the attack).
    AlreadyOpen,
    /// PIN trigger without a PIN supplied.
    PinRequired,
    /// PIN supplied is not 4 or 8 digits.
    BadPin,
}

/// The admission window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WpsWindow {
    state: WindowState,
    kind: TriggerKind,
    opened_ms: u64,
    registrar_bssid: Option<[u8; 6]>,
    /// Overlaps detected over the device lifetime.
    pub overlaps: u32,
    /// Windows expired without enrolment.
    pub expiries: u32,
}

impl WpsWindow {
    /// New window, idle.
    pub const fn new() -> Self {
        Self {
            state: WindowState::Idle,
            kind: TriggerKind::Pbc,
            opened_ms: 0,
            registrar_bssid: None,
            overlaps: 0,
            expiries: 0,
        }
    }

    /// Current state.
    pub const fn state(&self) -> WindowState {
        self.state
    }

    /// Registrar BSSID chosen, when one is.
    pub const fn registrar(&self) -> Option<[u8; 6]> {
        self.registrar_bssid
    }

    fn is_open(&self) -> bool {
        matches!(
            self.state,
            WindowState::Scanning | WindowState::RegistrarFound | WindowState::Exchanging
        )
    }

    /// Open the window. `pin` is required (4 or 8 digits) for
    /// PIN triggers and ignored for PBC.
    pub fn trigger(
        &mut self,
        kind: TriggerKind,
        pin: Option<&str>,
        now_ms: u64,
    ) -> Result<(), TriggerError> {
        self.expire_if_needed(now_ms);
        if self.is_open() {
            return Err(TriggerError::AlreadyOpen);
        }
        if kind == TriggerKind::Pin {
            match pin {
                None => return Err(TriggerError::PinRequired),
                Some(pin)
                    if !(pin.len() == 4 || pin.len() == 8)
                        || !pin.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    return Err(TriggerError::BadPin);
                }
                Some(_) => {}
            }
        }
        self.state = WindowState::Scanning;
        self.kind = kind;
        self.opened_ms = now_ms;
        self.registrar_bssid = None;
        Ok(())
    }

    /// Expire the window if its time has run out. Returns
    /// whether it expired on this call.
    pub fn expire_if_needed(&mut self, now_ms: u64) -> bool {
        if self.is_open() && now_ms.saturating_sub(self.opened_ms) > self.kind.window_ms() {
            self.state = WindowState::Expired;
            self.registrar_bssid = None;
            self.expiries = self.expiries.saturating_add(1);
            return true;
        }
        false
    }

    /// A selected registrar was sighted in scan results.
    /// Returns the state after the sighting. A second,
    /// different PBC registrar is an overlap: the window
    /// aborts and enrolment must not proceed with either.
    /// (PIN windows do not overlap-abort: the PIN itself
    /// selects the registrar.)
    pub fn registrar_sighted(&mut self, bssid: [u8; 6], now_ms: u64) -> WindowState {
        self.expire_if_needed(now_ms);
        match self.state {
            WindowState::Scanning => {
                self.registrar_bssid = Some(bssid);
                self.state = WindowState::RegistrarFound;
            }
            WindowState::RegistrarFound => {
                if self.registrar_bssid != Some(bssid) && self.kind == TriggerKind::Pbc {
                    self.state = WindowState::Overlap;
                    self.registrar_bssid = None;
                    self.overlaps = self.overlaps.saturating_add(1);
                }
            }
            _ => {}
        }
        self.state
    }

    /// Begin the exchange with the found registrar. Only from
    /// RegistrarFound; overlap/expired/scanning refuse.
    pub fn begin_exchange(&mut self, now_ms: u64) -> bool {
        self.expire_if_needed(now_ms);
        if self.state != WindowState::RegistrarFound {
            return false;
        }
        self.state = WindowState::Exchanging;
        true
    }

    /// Exchange finished.
    pub fn exchange_done(&mut self, success: bool) {
        if self.state == WindowState::Exchanging {
            self.state = if success {
                WindowState::Done
            } else {
                WindowState::Idle
            };
            if !success {
                self.registrar_bssid = None;
            }
        }
    }

    /// Cancel the window (user abort).
    pub fn cancel(&mut self) {
        self.state = WindowState::Idle;
        self.registrar_bssid = None;
    }
}

impl Default for WpsWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AP1: [u8; 6] = [0, 1, 2, 3, 4, 5];
    const AP2: [u8; 6] = [6, 7, 8, 9, 10, 11];

    #[test]
    fn pbc_happy_path() {
        let mut window = WpsWindow::new();
        window.trigger(TriggerKind::Pbc, None, 0).unwrap();
        assert_eq!(window.state(), WindowState::Scanning);
        assert_eq!(
            window.registrar_sighted(AP1, 1_000),
            WindowState::RegistrarFound
        );
        assert_eq!(window.registrar(), Some(AP1));
        assert!(window.begin_exchange(2_000));
        window.exchange_done(true);
        assert_eq!(window.state(), WindowState::Done);
    }

    #[test]
    fn second_pbc_registrar_is_overlap_abort() {
        let mut window = WpsWindow::new();
        window.trigger(TriggerKind::Pbc, None, 0).unwrap();
        window.registrar_sighted(AP1, 100);
        // Same registrar re-sighted: fine.
        assert_eq!(
            window.registrar_sighted(AP1, 200),
            WindowState::RegistrarFound
        );
        assert_eq!(window.registrar_sighted(AP2, 300), WindowState::Overlap);
        assert_eq!(window.registrar(), None);
        assert!(!window.begin_exchange(400));
        assert_eq!(window.overlaps, 1);
    }

    #[test]
    fn pin_window_does_not_overlap_abort() {
        let mut window = WpsWindow::new();
        window
            .trigger(TriggerKind::Pin, Some("12345670"), 0)
            .unwrap();
        window.registrar_sighted(AP1, 100);
        assert_eq!(
            window.registrar_sighted(AP2, 200),
            WindowState::RegistrarFound
        );
    }

    #[test]
    fn trigger_validation_and_no_extension() {
        let mut window = WpsWindow::default();
        assert_eq!(
            window.trigger(TriggerKind::Pin, None, 0),
            Err(TriggerError::PinRequired)
        );
        assert_eq!(
            window.trigger(TriggerKind::Pin, Some("12ab"), 0),
            Err(TriggerError::BadPin)
        );
        window.trigger(TriggerKind::Pbc, None, 0).unwrap();
        assert_eq!(
            window.trigger(TriggerKind::Pbc, None, 60_000),
            Err(TriggerError::AlreadyOpen)
        );
    }

    #[test]
    fn window_expires_and_can_retrigger() {
        let mut window = WpsWindow::new();
        window.trigger(TriggerKind::Pbc, None, 0).unwrap();
        assert!(window.expire_if_needed(PBC_WALK_TIME_MS + 1));
        assert_eq!(window.state(), WindowState::Expired);
        assert_eq!(window.expiries, 1);
        window
            .trigger(TriggerKind::Pbc, None, PBC_WALK_TIME_MS + 2)
            .unwrap();
        assert_eq!(window.state(), WindowState::Scanning);
    }

    #[test]
    fn cancel_and_failed_exchange_reset() {
        let mut window = WpsWindow::new();
        window.trigger(TriggerKind::Pbc, None, 0).unwrap();
        window.cancel();
        assert_eq!(window.state(), WindowState::Idle);
        window.trigger(TriggerKind::Pbc, None, 0).unwrap();
        window.registrar_sighted(AP1, 10);
        window.begin_exchange(20);
        window.exchange_done(false);
        assert_eq!(window.state(), WindowState::Idle);
        assert_eq!(window.registrar(), None);
    }
}
