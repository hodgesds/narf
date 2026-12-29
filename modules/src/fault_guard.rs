// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fault-contained entry into module code (#4011 S2).
//!
//! Every synchronous entry into a module — `init`, `exit`, and each
//! call-gate callback — runs through [`run_module_code`] inside the
//! module's domain scope. The entry is wrapped in the recoverable
//! trampoline for the running architecture
//! (`narf_arch::x86_64::domain_fault` /
//! `narf_arch::aarch64::domain_fault`): a domain-enforcement fault —
//! PKS `PF_PK` or a PCID private/confined slot refusal on x86_64, a
//! synchronous MTE tag-check fault on aarch64 — whose instruction
//! pointer is inside the module image resumes at the trampoline
//! instead of panicking, and the caller quarantines the module
//! (terminal until reboot; the call gate reports `-EIO` and refuses
//! every later entry). Everything else keeps the panic surface: a
//! fault in kernel ABI code, a null dereference, a write to sealed
//! text, a builtin (no entry is armed for builtin code), BPF (its
//! own extable surface, no quarantine owner), and any fault where
//! no enforcer is live — on aarch64 without MTE there is no tag
//! check to fault against, so the entry runs unguarded rather than
//! pretending at containment.

use crate::loader::Module;

/// A contained domain-enforcement fault, arch-neutral view.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ContainedFault {
    /// Faulting linear address.
    pub addr: u64,
    /// Faulting instruction pointer, inside the module image.
    pub rip: u64,
}

/// Image range `[lo, hi)` for `module`, or `(0, 0)` once released.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn image_range(module: &Module) -> (u64, u64) {
    match module.image.lock().as_ref() {
        Some(image) => (image.base, image.base + (image.pages as u64) * 4096),
        None => (0, 0),
    }
}

/// Run one synchronous entry into `module`'s code. The caller owns
/// the domain scope and the lifecycle transition; this only provides
/// the recoverable trampoline and reports a contained fault.
///
/// Captures of `call` must be abandonment-safe (see the arch
/// `domain_fault` modules): on the fault path they are leaked,
/// never dropped.
///
/// What the entry asked to keep of the CPU (`narf_preempt_disable`,
/// `narf_sleep_lock_begin`) ends with it. Abandoned with a lock held, or left
/// with one by a mistake, it would keep every other task off the CPU for good.
pub fn run_module_code<T>(module: &Module, call: impl FnOnce() -> T) -> Result<T, ContainedFault> {
    let before = narf_scheduler::callback_state::kept();
    let outcome = run_guarded(module, call);
    let _ = narf_scheduler::callback_state::give_back(before);
    outcome
}

fn run_guarded<T>(module: &Module, call: impl FnOnce() -> T) -> Result<T, ContainedFault> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let (lo, hi) = image_range(module);
        // With the id of another task, from a CPU the timer moved this one off
        // during the lookup, a fault in `call` would not be recognized as ours.
        let owner = {
            let _stay = narf_scheduler::stackful::preempt_disable();
            narf_scheduler::current_task_id().raw()
        };
        #[cfg(target_arch = "x86_64")]
        {
            narf_arch::x86_64::domain_fault::run_guarded(owner, module.domain.raw(), lo, hi, call)
                .map_err(|fault| ContainedFault {
                    addr: fault.addr,
                    rip: fault.rip,
                })
        }
        #[cfg(target_arch = "aarch64")]
        {
            narf_arch::aarch64::domain_fault::run_guarded(owner, module.domain.raw(), lo, hi, call)
                .map_err(|fault| ContainedFault {
                    addr: fault.addr,
                    rip: fault.pc,
                })
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = module;
        Ok(call())
    }
}

/// Mark `module` quarantined after a contained fault. Idempotent and
/// one-way: a module already `Going`/`Dead` keeps its state (an
/// in-flight unload owns it), `Loading`/`Live` become `Quarantined`.
/// Returns true when this call made the transition, for the log line.
pub fn quarantine(module: &Module) -> bool {
    use crate::lifecycle::ModuleState;
    let mut state = module.state.lock();
    if matches!(*state, ModuleState::Loading | ModuleState::Live) {
        *state = ModuleState::Quarantined;
        true
    } else {
        false
    }
}
