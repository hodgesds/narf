// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IOMMU domain attach state machine (#4014 whole-issue).
//!
//! Even under the translation opt-in, a device nobody attaches
//! kept untranslated DMA to all of RAM. Linux gives unattached
//! devices the blocking domain. This module is the per-device
//! state machine: blocking by default, translated on attach,
//! back to blocking on detach, passthrough only as an explicit
//! named state — never the resting state.

/// What a device's DMA currently does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeviceDomain {
    /// Blocking domain: DMA faults (Linux blocked domain).
    #[default]
    Blocking,
    /// Translated through the attached domain.
    Translated(u32),
    /// Explicit passthrough (opt-in only).
    Passthrough,
}

/// Events that move a device between domain states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainEvent {
    /// Attach to a translated domain.
    Attach(u32),
    /// Detach from the current domain.
    Detach,
    /// Explicit passthrough request (policy-approved).
    RequestPassthrough,
    /// Device reset / reprobe.
    Reset,
}

impl DeviceDomain {
    /// Apply an event. Invalid transitions return false and
    /// leave the state unchanged.
    pub fn apply(&mut self, event: DomainEvent) -> bool {
        match (*self, event) {
            (_, DomainEvent::Reset) => {
                *self = DeviceDomain::Blocking;
                true
            }
            (DeviceDomain::Blocking, DomainEvent::Attach(id)) => {
                *self = DeviceDomain::Translated(id);
                true
            }
            (DeviceDomain::Translated(_), DomainEvent::Detach) => {
                *self = DeviceDomain::Blocking;
                true
            }
            (DeviceDomain::Blocking, DomainEvent::RequestPassthrough) => {
                *self = DeviceDomain::Passthrough;
                true
            }
            (DeviceDomain::Passthrough, DomainEvent::Detach) => {
                *self = DeviceDomain::Blocking;
                true
            }
            _ => false,
        }
    }

    /// Can the device DMA to arbitrary RAM right now?
    pub const fn unrestricted_dma(self) -> bool {
        matches!(self, DeviceDomain::Passthrough)
    }

    /// Can the device DMA at all?
    pub const fn dma_allowed(self) -> bool {
        !matches!(self, DeviceDomain::Blocking)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocking_is_the_resting_state() {
        let mut d = DeviceDomain::default();
        assert_eq!(d, DeviceDomain::Blocking);
        assert!(!d.dma_allowed());
        assert!(d.apply(DomainEvent::Attach(3)));
        assert_eq!(d, DeviceDomain::Translated(3));
        assert!(d.dma_allowed() && !d.unrestricted_dma());
        assert!(d.apply(DomainEvent::Detach));
        assert_eq!(d, DeviceDomain::Blocking);
    }

    #[test]
    fn passthrough_is_explicit_and_reset_blocks() {
        let mut d = DeviceDomain::Blocking;
        assert!(d.apply(DomainEvent::RequestPassthrough));
        assert!(d.unrestricted_dma());
        assert!(d.apply(DomainEvent::Reset));
        assert_eq!(d, DeviceDomain::Blocking);
        // Cannot jump straight from translated to passthrough.
        let mut d = DeviceDomain::Translated(1);
        assert!(!d.apply(DomainEvent::RequestPassthrough));
        assert_eq!(d, DeviceDomain::Translated(1));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_iommu_domain_state() -> TestResult {
        let d = DeviceDomain::default();
        if d.dma_allowed() {
            return TestResult::Fail("unattached device can DMA");
        }
        TestResult::Pass
    }
    kernel_test_in!("io/iommu", smoke_iommu_domain_state);
}
