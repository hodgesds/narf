// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Power-management callbacks run in the protection domain of their driver.
//!
//! A sleep transition, a runtime suspend and a sysfs write reach a driver
//! under the rights of whoever asked, while the state that the driver built
//! in its own domain (a job, a stream, a pending request) is that domain's
//! memory. Each of the callback traits therefore has a `domain`, and the core
//! enters it around the callback: [`crate::device_pm::DevicePmOps`],
//! [`crate::system_pm::AsyncSystemPm`] and
//! [`crate::runtime_pm::RuntimePmOps`]. Linux has one address space for the
//! kernel and no counterpart.

use core::future::Future;

use narf_lib::id::DomainId;
use narf_scheduler::domain_scope::{DomainTask, NestedDomainScope};

/// The scope of one synchronous callback of a driver of `domain`; `None` for
/// [`DomainId::FRAME`], whose callbacks keep the caller's rights.
pub(crate) fn scope(domain: DomainId) -> Option<NestedDomainScope> {
    (domain != DomainId::FRAME).then(|| NestedDomainScope::enter(domain))
}

/// An asynchronous callback of a driver of `domain`: `make` builds its future
/// there, and there it is polled and dropped.
pub(crate) fn future<F: Future>(domain: DomainId, make: impl FnOnce() -> F) -> DomainTask<F> {
    let future = {
        let _scope = scope(domain);
        make()
    };
    DomainTask::new(future, domain)
}
