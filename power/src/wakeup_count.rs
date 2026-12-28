// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wakeup-count accounting for opportunistic suspend (#4084).
//!
//! `/sys/power/autosleep`, wake locks, and the re-entry loop
//! landed. The race they depend on is Linux's wakeup count
//! (`kernel/power/wakeup_reason.c`, `pm_get_wakeup_count` /
//! `pm_save_wakeup_count` / `pm_wakeup_pending`): userspace
//! reads the count, decides to suspend, and the suspend aborts
//! if a wakeup event landed in between. This module is that
//! accounting core: event counting, the save/check handshake,
//! and wakeup-source activity that feeds the count. Wiring the
//! sysfs `wakeup_count` file to it remains the remainder.

use alloc::string::String;
use narf_lib::tcb_arena::TcbVec;

/// One wakeup source (Linux `struct wakeup_source`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WakeupSource {
    /// Source name for `/sys/kernel/debug/wakeup_sources`.
    pub name: String,
    /// Times the source activated.
    pub active_count: u64,
    /// Times the source caused a wakeup from suspend.
    pub wakeup_count: u64,
    /// Currently active (holding the system awake).
    pub active: bool,
}

/// The wakeup accounting state.
#[derive(Clone, Debug, Default)]
pub struct WakeupAccounting {
    /// Total wakeup events since boot (the `wakeup_count` file).
    events: u64,
    /// Count saved by `pm_save_wakeup_count`, when armed.
    saved: Option<u64>,
    sources: TcbVec<WakeupSource>,
}

impl WakeupAccounting {
    /// Fresh accounting, no events.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a wakeup source by name (idempotent).
    pub fn register_source(&mut self, name: &str) {
        if !self.sources.iter().any(|s| s.name == name) {
            self.sources.push(WakeupSource {
                name: String::from(name),
                active_count: 0,
                wakeup_count: 0,
                active: false,
            });
        }
    }

    /// A wakeup event from `source`: the count advances and the
    /// source is marked active until [`Self::deactivate`].
    pub fn wakeup_event(&mut self, source: &str) {
        self.events = self.events.wrapping_add(1);
        self.register_source(source);
        if let Some(s) = self.sources.iter_mut().find(|s| s.name == source) {
            s.active_count += 1;
            s.wakeup_count += 1;
            s.active = true;
        }
    }

    /// The source went inactive.
    pub fn deactivate(&mut self, source: &str) {
        if let Some(s) = self.sources.iter_mut().find(|s| s.name == source) {
            s.active = false;
        }
    }

    /// `pm_get_wakeup_count`: the current event count.
    pub const fn count(&self) -> u64 {
        self.events
    }

    /// `pm_save_wakeup_count`: arm the check with the count
    /// userspace read. Returns false when a wakeup is already
    /// pending (a source is active), in which case Linux refuses
    /// to arm and the suspend must not proceed.
    pub fn save_count(&mut self, count: u64) -> bool {
        if self.any_active() {
            return false;
        }
        self.saved = Some(count);
        true
    }

    /// `pm_wakeup_pending`: a wakeup landed after the save, or a
    /// source is active — abort the suspend.
    pub fn wakeup_pending(&self) -> bool {
        if self.any_active() {
            return true;
        }
        match self.saved {
            Some(saved) => saved != self.events,
            None => false,
        }
    }

    /// Any source currently holding the system awake?
    pub fn any_active(&self) -> bool {
        self.sources.iter().any(|s| s.active)
    }

    /// Sources, registration order.
    pub fn sources(&self) -> &[WakeupSource] {
        &self.sources
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_check_handshake() {
        let mut w = WakeupAccounting::new();
        assert_eq!(w.count(), 0);
        assert!(w.save_count(0));
        assert!(!w.wakeup_pending());
        w.wakeup_event("rtc");
        assert_eq!(w.count(), 1);
        assert!(w.wakeup_pending(), "event after save aborts suspend");
        w.deactivate("rtc");
        assert!(w.wakeup_pending(), "count still differs from saved");
        assert!(w.save_count(1));
        assert!(!w.wakeup_pending());
    }

    #[test]
    fn active_source_blocks_save() {
        let mut w = WakeupAccounting::new();
        w.wakeup_event("lid");
        assert!(!w.save_count(w.count()));
        w.deactivate("lid");
        assert!(w.save_count(w.count()));
    }

    #[test]
    fn source_accounting() {
        let mut w = WakeupAccounting::new();
        w.register_source("wifi");
        w.register_source("wifi");
        w.wakeup_event("wifi");
        w.wakeup_event("wifi");
        assert_eq!(w.sources().len(), 1);
        assert_eq!(w.sources()[0].wakeup_count, 2);
        assert!(w.any_active());
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_wakeup_count() -> TestResult {
        let mut w = WakeupAccounting::new();
        if !w.save_count(0) {
            return TestResult::Fail("save refused with no sources");
        }
        w.wakeup_event("smoke");
        if !w.wakeup_pending() {
            return TestResult::Fail("wakeup after save not pending");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/autosleep", smoke_wakeup_count);
}
