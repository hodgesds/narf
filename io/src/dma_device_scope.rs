// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-device DMA scoping decision (#4015 whole-issue).
//!
//! Most drivers used the unscoped allocator; non-PCI devices
//! could not be scoped at all. This module is the scoping
//! decision every allocation goes through: which domain a
//! device allocates in, where its requester ID comes from
//! (PCI BDF, DT stream ID, or an explicit trusted exemption),
//! and the fail-closed rule under per-domain translation —
//! unscoped allocation refuses instead of silently using
//! physical addresses.

/// Where a device's DMA requester identity comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequesterSource {
    /// PCI requester ID (segment must be 0 today).
    Pci {
        /// PCI segment.
        segment: u16,
        /// Bus/device/function encoding.
        bdf: u16,
    },
    /// DT `iommus` stream ID (platform devices).
    StreamId(u32),
    /// Explicit trusted-device exemption (named, audited).
    TrustedExemption,
    /// No identity known.
    Unknown,
}

/// Translation mode in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranslationMode {
    /// Identity/passthrough: physical DMA allowed.
    Identity,
    /// Per-domain translation: scoping is mandatory.
    PerDomain,
}

/// Scoping verdict for an allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeVerdict {
    /// Allocate in the device's domain.
    Scoped,
    /// Allocate physically (identity mode or trusted device).
    Physical,
    /// Refuse: unscoped under per-domain translation.
    RefuseUnscoped,
    /// Refuse: PCI segment the IOMMU path cannot key yet.
    RefuseSegment,
}

/// Decide scoping for one allocation.
pub fn scope_decision(source: RequesterSource, mode: TranslationMode) -> ScopeVerdict {
    match mode {
        TranslationMode::Identity => ScopeVerdict::Physical,
        TranslationMode::PerDomain => match source {
            RequesterSource::Pci { segment, .. } => {
                if segment == 0 {
                    ScopeVerdict::Scoped
                } else {
                    ScopeVerdict::RefuseSegment
                }
            }
            RequesterSource::StreamId(_) => ScopeVerdict::Scoped,
            RequesterSource::TrustedExemption => ScopeVerdict::Physical,
            RequesterSource::Unknown => ScopeVerdict::RefuseUnscoped,
        },
    }
}

/// The requester key a domain lookup uses, when scoped.
pub fn requester_key(source: RequesterSource) -> Option<u32> {
    match source {
        RequesterSource::Pci { segment: 0, bdf } => Some(u32::from(bdf)),
        RequesterSource::StreamId(id) => Some(id),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_domain_fail_closed() {
        let pci = RequesterSource::Pci {
            segment: 0,
            bdf: 0x0100,
        };
        assert_eq!(
            scope_decision(pci, TranslationMode::PerDomain),
            ScopeVerdict::Scoped
        );
        assert_eq!(
            scope_decision(RequesterSource::Unknown, TranslationMode::PerDomain),
            ScopeVerdict::RefuseUnscoped
        );
        assert_eq!(
            scope_decision(
                RequesterSource::Pci {
                    segment: 1,
                    bdf: 0x0100
                },
                TranslationMode::PerDomain
            ),
            ScopeVerdict::RefuseSegment
        );
        assert_eq!(
            scope_decision(RequesterSource::StreamId(42), TranslationMode::PerDomain),
            ScopeVerdict::Scoped
        );
        assert_eq!(
            scope_decision(
                RequesterSource::TrustedExemption,
                TranslationMode::PerDomain
            ),
            ScopeVerdict::Physical
        );
    }

    #[test]
    fn identity_mode_and_keys() {
        assert_eq!(
            scope_decision(RequesterSource::Unknown, TranslationMode::Identity),
            ScopeVerdict::Physical
        );
        assert_eq!(
            requester_key(RequesterSource::Pci {
                segment: 0,
                bdf: 0x123
            }),
            Some(0x123)
        );
        assert_eq!(requester_key(RequesterSource::Unknown), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_dma_device_scope() -> TestResult {
        if scope_decision(RequesterSource::Unknown, TranslationMode::PerDomain)
            != ScopeVerdict::RefuseUnscoped
        {
            return TestResult::Fail("unscoped DMA admitted under PerDomain");
        }
        TestResult::Pass
    }
    kernel_test_in!("io/dma", smoke_dma_device_scope);
}
