// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IOMMU group-shared default domains (#4016 whole-issue).
//!
//! Default DMA domains were per-BDF, so two functions in one
//! ACS-alias group got separate page tables — a false isolation
//! boundary, since the hardware cannot distinguish them. This
//! module is the group-keyed assignment core: devices sharing
//! a group share one default domain, with reference counting so
//! the domain lives until the last function detaches.

use narf_lib::tcb_arena::TcbVec;

/// One device's group membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceGroup {
    /// Requester ID (BDF encoding).
    pub requester_id: u16,
    /// IOMMU group ID.
    pub group_id: u32,
}

/// A shared default domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedDomain {
    /// Domain identifier.
    pub domain_id: u32,
    /// Group it serves.
    pub group_id: u32,
    /// Devices attached.
    pub refcount: u32,
}

/// Group-keyed domain registry.
#[derive(Clone, Debug, Default)]
pub struct GroupDomains {
    domains: TcbVec<SharedDomain>,
    next_id: u32,
}

impl GroupDomains {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// The default domain for a device: the existing domain for
    /// its group, or a new one. Attaching the same device twice
    /// is the caller's bug; each call takes a reference.
    pub fn attach(&mut self, device: DeviceGroup) -> u32 {
        if let Some(d) = self
            .domains
            .iter_mut()
            .find(|d| d.group_id == device.group_id)
        {
            d.refcount += 1;
            return d.domain_id;
        }
        self.next_id += 1;
        let domain_id = self.next_id;
        self.domains.push(SharedDomain {
            domain_id,
            group_id: device.group_id,
            refcount: 1,
        });
        domain_id
    }

    /// Detach a device from its group's domain. The domain is
    /// released when the last function detaches. Returns false
    /// when the group has no domain.
    pub fn detach(&mut self, device: DeviceGroup) -> bool {
        let Some(pos) = self
            .domains
            .iter()
            .position(|d| d.group_id == device.group_id)
        else {
            return false;
        };
        self.domains[pos].refcount = self.domains[pos].refcount.saturating_sub(1);
        if self.domains[pos].refcount == 0 {
            self.domains.remove(pos);
        }
        true
    }

    /// Domain serving a group, if any.
    pub fn domain_for_group(&self, group_id: u32) -> Option<u32> {
        self.domains
            .iter()
            .find(|d| d.group_id == group_id)
            .map(|d| d.domain_id)
    }

    /// Live domains.
    pub fn domains(&self) -> &[SharedDomain] {
        &self.domains
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(rid: u16, group: u32) -> DeviceGroup {
        DeviceGroup {
            requester_id: rid,
            group_id: group,
        }
    }

    #[test]
    fn group_members_share_domain() {
        let mut r = GroupDomains::new();
        let a = r.attach(dev(0x0100, 7));
        let b = r.attach(dev(0x0101, 7));
        assert_eq!(a, b, "same group, same domain");
        let c = r.attach(dev(0x0200, 8));
        assert_ne!(a, c);
        assert_eq!(r.domains().len(), 2);
    }

    #[test]
    fn domain_lives_until_last_detach() {
        let mut r = GroupDomains::new();
        r.attach(dev(0x0100, 7));
        r.attach(dev(0x0101, 7));
        assert!(r.detach(dev(0x0100, 7)));
        assert!(r.domain_for_group(7).is_some());
        assert!(r.detach(dev(0x0101, 7)));
        assert!(r.domain_for_group(7).is_none());
        assert!(!r.detach(dev(0x0101, 7)));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_iommu_group_domain() -> TestResult {
        let mut r = GroupDomains::new();
        let a = r.attach(DeviceGroup {
            requester_id: 0x100,
            group_id: 1,
        });
        let b = r.attach(DeviceGroup {
            requester_id: 0x101,
            group_id: 1,
        });
        if a != b {
            return TestResult::Fail("group members got separate domains");
        }
        TestResult::Pass
    }
    kernel_test_in!("io/iommu", smoke_iommu_group_domain);
}
