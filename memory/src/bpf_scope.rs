// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Entering the BPF domain scope from inside `memory`.
//!
//! The BPF crate's `domain::enter` is the program-execution scope
//! (perf accounting, guard cleanup, preemption pin). This is the
//! narrower hardware scope the memory subsystem itself needs to
//! touch BPF-keyed pages it owns — map storage, arena/text aliases —
//! from FRAME-side code (smokes, introspection copies) without a
//! dependency cycle through the scheduler. Callers that can migrate
//! must pin preemption themselves, as the BPF crate's scope does;
//! the scheduler saves/restores the hardware rights and the logical
//! domain byte per task either way.

use narf_lib::id::DomainId;

/// An open BPF hardware scope. Restores the previous logical domain
/// and hardware rights on drop. Nested entry when already in the
/// BPF domain is a no-op.
#[derive(Debug)]
#[must_use = "the BPF scope ends when the guard is dropped"]
pub struct BpfScope {
    previous: Option<u8>,
    #[cfg(target_arch = "x86_64")]
    saved: Option<narf_arch::x86_64::pks::SavedPkrs>,
    #[cfg(target_arch = "aarch64")]
    saved: Option<narf_arch::aarch64::mte::SavedMteState>,
    _not_send: core::marker::PhantomData<*mut ()>,
}

/// Enter the BPF domain (FRAME+BPF reachable, every other domain
/// denied) until the guard drops.
#[inline]
pub fn enter() -> BpfScope {
    if narf_arch::current_domain_byte() == DomainId::BPF.raw() {
        return BpfScope {
            previous: None,
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            saved: None,
            _not_send: core::marker::PhantomData,
        };
    }
    let previous = narf_arch::enter_domain_scope(DomainId::BPF.raw());
    #[cfg(target_arch = "x86_64")]
    let saved = {
        use narf_arch::DomainPrimitive;
        if narf_arch::x86_64::pks::is_active() || narf_arch::x86_64::pcid::is_active() {
            // SAFETY: CPL0; FRAME stays reachable, BPF admitted;
            // balanced by exit_domain in Drop.
            Some(unsafe {
                narf_arch::x86_64::Pks::enter_domain(DomainId::FRAME.raw(), DomainId::BPF.raw())
            })
        } else {
            None
        }
    };
    #[cfg(target_arch = "aarch64")]
    let saved = {
        use narf_arch::DomainPrimitive;
        if narf_arch::aarch64::mte::supported() {
            // SAFETY: EL1 with MTE present; balanced in Drop.
            Some(unsafe {
                narf_arch::aarch64::Mte::enter_domain(DomainId::FRAME.raw(), DomainId::BPF.raw())
            })
        } else {
            None
        }
    };
    BpfScope {
        previous: Some(previous),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        saved,
        _not_send: core::marker::PhantomData,
    }
}

impl Drop for BpfScope {
    #[inline]
    fn drop(&mut self) {
        let Some(previous) = self.previous else {
            return;
        };
        narf_arch::exit_domain_scope(previous);
        #[cfg(target_arch = "x86_64")]
        if let Some(saved) = self.saved {
            use narf_arch::DomainPrimitive;
            // SAFETY: the value enter_domain returned, same CPU.
            unsafe { narf_arch::x86_64::Pks::exit_domain(saved) };
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(saved) = self.saved {
            use narf_arch::DomainPrimitive;
            // SAFETY: the value enter_domain returned, same CPU.
            unsafe { narf_arch::aarch64::Mte::exit_domain(saved) };
        }
    }
}
