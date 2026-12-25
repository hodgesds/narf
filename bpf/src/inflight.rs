// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What keeps an object alive while a program looks at it without a lock.
//!
//! A program that runs in an interrupt or an NMI finds perf events and other
//! programs through plain pointers. It says so first ([`enter`]). Whoever takes
//! such a pointer out of its place waits ([`quiesce`]) until every look that may
//! have found it is over, and frees the object after that. `narf-rcu` does not
//! serve here: a CPU that it takes for idle may still take an NMI.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};

#[repr(align(64))]
struct Cpu {
    /// Looks that are going on, one inside the other.
    depth: AtomicU32,
    /// How often the outermost one was over.
    passes: AtomicU32,
}

static CPUS: [Cpu; MAX_CPUS] = [const {
    Cpu {
        depth: AtomicU32::new(0),
        passes: AtomicU32::new(0),
    }
}; MAX_CPUS];

/// A look that is going on. It ends on the CPU it began on.
#[derive(Debug)]
#[must_use = "the look ends when this is dropped"]
pub struct Look {
    cpu: usize,
    _not_send: PhantomData<*const ()>,
}

/// Begin to look. The caller stays on its CPU until the result is dropped: it
/// runs in an interrupt or with interrupts or preemption off.
pub fn enter() -> Look {
    let cpu = current_cpu();
    if let Some(state) = CPUS.get(cpu) {
        // SeqCst, with the swap of a pointer in `quiesce`'s caller: either this
        // look finds the pointer gone or `quiesce` finds the look.
        state.depth.fetch_add(1, Ordering::SeqCst);
    }
    Look {
        cpu,
        _not_send: PhantomData,
    }
}

impl Drop for Look {
    fn drop(&mut self) {
        if let Some(state) = CPUS.get(self.cpu) {
            if state.depth.fetch_sub(1, Ordering::SeqCst) == 1 {
                state.passes.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
}

/// Wait until every look that began before has ended. For a task that is not
/// looking itself. A look lasts no longer than a program runs.
pub fn quiesce() {
    // Nothing looks on this CPU while the task runs on it.
    let _here = narf_scheduler::preempt_disable();
    let here = current_cpu();
    for (cpu, state) in CPUS.iter().enumerate().take(narf_lib::smp::cpu_id_bound()) {
        if cpu == here {
            continue;
        }
        let passes = state.passes.load(Ordering::SeqCst);
        while state.depth.load(Ordering::SeqCst) != 0
            && state.passes.load(Ordering::SeqCst) == passes
        {
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
    }
}
