// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The protection domain of the graphics drivers.
//!
//! What an ioctl of a DRM file allocates (buffers, jobs, fences, a commit) is
//! this domain's memory, and only code that runs in it reaches that memory.
//! So does every other way into the drivers: a service task is spawned here,
//! and a callback that the kernel makes under its own rights (power
//! management, the last unmap of a buffer) enters the domain first. What the
//! drivers hand to the rest of the kernel is shared memory instead
//! (`narf_lib::sync::shared_arc`).
//!
//! Linux has one address space for all of the kernel and no counterpart.

use core::future::Future;

use narf_lib::id::DomainId;
use narf_scheduler::TaskId;

/// The graphics domain.
pub(crate) const GRAPHICS: DomainId = DomainId::DRIVER_2;

/// [`narf_scheduler::spawn`] of a graphics service task.
#[cfg(any(feature = "amdgpu", feature = "intel"))]
#[inline]
#[track_caller]
pub(crate) fn spawn<F: Future<Output = ()> + Send + 'static>(task: F) -> TaskId {
    narf_scheduler::spawn_in_domain(task, GRAPHICS)
}

/// [`narf_scheduler::spawn_with_spec`] of a graphics service task.
#[inline]
#[track_caller]
pub(crate) fn spawn_with_spec<F: Future<Output = ()> + Send + 'static>(
    task: F,
    spec: narf_scheduler::TaskSpec,
) -> TaskId {
    narf_scheduler::spawn_with_spec_in_domain(task, spec, GRAPHICS)
}

/// [`narf_scheduler::spawn_stackful`] of a graphics service task.
#[cfg(feature = "intel")]
#[inline]
pub(crate) fn spawn_stackful<F: Future<Output = ()> + Send + 'static>(task: F) -> TaskId {
    narf_scheduler::spawn_stackful_in_domain(task, GRAPHICS)
}

/// What a file of this domain keeps, dropped inside it when the last
/// descriptor goes.
pub(crate) type Owned<T> = narf_filesystem::ioctl_domain::InstanceOwned<T>;

/// `value` as a field of such a file.
pub(crate) fn owned<T>(value: T) -> Owned<T> {
    Owned::new(GRAPHICS, value)
}

/// Enter the graphics domain for one synchronous callback.
pub(crate) fn enter() -> narf_scheduler::domain_scope::NestedDomainScope {
    narf_scheduler::domain_scope::NestedDomainScope::enter(GRAPHICS)
}
