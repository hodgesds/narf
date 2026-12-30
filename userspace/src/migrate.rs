// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Root → `AddressSpace` resolver — the task-layer half of
//! [`narf_memory::migrate::AddressSpaceResolver`].
//!
//! `memory` defines the migration seam but cannot enumerate address spaces. This
//! resolves a page-table root by scanning resident tasks for the one whose
//! address-space root matches, and installs it at boot. (A `root → AS` index is
//! a follow-up; a linear scan is fine for the low frequency of migration. It allocates
//! nothing, since a refused allocation moves pages too.)

use alloc::sync::Arc;

use narf_memory::address_space::AddressSpace;
use narf_memory::migrate::AddressSpaceResolver;
use narf_memory::PhysAddr;
use narf_scheduler::TaskId;

/// The default resolver: match a page-table root against every resident task's
/// address space.
struct TaskAddressSpaceResolver;

static TASK_ADDRESS_SPACE_RESOLVER: TaskAddressSpaceResolver = TaskAddressSpaceResolver;

impl AddressSpaceResolver for TaskAddressSpaceResolver {
    fn resolve(&self, root: PhysAddr) -> Option<Arc<AddressSpace>> {
        self.resolve_with_process(root).map(|(space, _)| space)
    }

    fn resolve_with_process(&self, root: PhysAddr) -> Option<(Arc<AddressSpace>, u64)> {
        // Pages are moved for an allocation that was refused, so this makes none.
        let mut found = None;
        crate::task::for_each_identity(|tid, pid| {
            // Kernel identities (pid 0) have no user address space.
            if pid != 0 {
                found = narf_scheduler::address_space_of_live(TaskId(tid))
                    .filter(|aspace| aspace.root == root)
                    .map(|aspace| (aspace, pid));
            }
            found.is_none()
        });
        found
    }
}

/// Install the default root→AddressSpace resolver into the memory crate. Call
/// once at boot, before migration runs.
pub fn install() {
    narf_memory::migrate::register_address_space_resolver(&TASK_ADDRESS_SPACE_RESOLVER);
}
