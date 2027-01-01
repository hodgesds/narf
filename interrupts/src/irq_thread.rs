// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Follows Linux kernel/irq/manage.c setup_irq_thread, irq_thread,
// irq_wait_for_interrupt and irq_thread_check_affinity, at ~/git/linux
// ecd997b0189a.

//! Interrupt handler tasks that run where their interrupt is delivered:
//! Linux's threaded handlers (`request_threaded_irq` → `setup_irq_thread`).
//!
//! A driver's bottom half — the task that loops on
//! [`crate::wait::wait_for_irq`] — is spawned with [`spawn_irq_thread`]
//! instead of a plain `narf_scheduler::spawn`, which would leave it on any
//! CPU. The task starts on the vector's effective CPU and, as Linux's
//! `irq_thread` does through `irq_thread_check_affinity` each time it
//! wakes, re-pins itself whenever the vector's placement changes
//! ([`crate::affinity::thread_affinity_generation`]: a `/proc/irq` write,
//! a driver's `irq_set_affinity`, a hotplug migration). When a CPU goes
//! offline the core re-pins the tasks of the vectors it moved
//! ([`follow_vectors`]), as Linux's scheduler moves a dying CPU's irq
//! threads.
//!
//! The task may run on any CPU: everything it touches must be SMP-safe
//! (lock-protected driver state, no per-CPU assumptions).

use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::{Affinity, CpuId, TaskId, TaskSpec, WorkKind};

/// Live irq threads the registry tracks. Fixed storage, never a
/// heap buffer: `spawn_irq_thread_in_domain` is called from driver
/// probe / domain work, and a registry buffer grown in that domain
/// would sit in its keyed slab for the FRAME hotplug path
/// ([`follow_vectors`]) to fault on (the shared-allocation sweep).
/// Past the cap a thread still runs; only the affinity-follow
/// registry misses it, and its own per-poll check still re-pins it.
pub const MAX_IRQ_THREADS: usize = 512;

struct ThreadTable {
    entries: [Option<(u8, TaskId)>; MAX_IRQ_THREADS],
    len: usize,
}

impl ThreadTable {
    const fn new() -> Self {
        Self {
            entries: [None; MAX_IRQ_THREADS],
            len: 0,
        }
    }
    fn iter(&self) -> impl Iterator<Item = (u8, TaskId)> + '_ {
        self.entries[..self.len].iter().filter_map(|e| *e)
    }
    fn push(&mut self, entry: (u8, TaskId)) {
        if self.len < MAX_IRQ_THREADS {
            self.entries[self.len] = Some(entry);
            self.len += 1;
        }
    }
    fn retain(&mut self, mut keep: impl FnMut(u8, TaskId) -> bool) {
        let mut write = 0;
        for read in 0..self.len {
            let entry = self.entries[read].expect("threads below len are present");
            if keep(entry.0, entry.1) {
                self.entries[write] = Some(entry);
                write += 1;
            }
        }
        for slot in &mut self.entries[write..self.len] {
            *slot = None;
        }
        self.len = write;
    }
}

/// Live irq threads: (vector, task).
static THREADS: IrqSafeSpinLock<ThreadTable> = IrqSafeSpinLock::new(ThreadTable::new());

/// The CPU an irq thread of `vector` belongs on: its effective CPU, the
/// boot CPU while it has none (not started yet, or a managed vector shut
/// down).
pub fn irq_thread_cpu(vector: u8) -> Option<usize> {
    crate::affinity::irq_effective_cpu(vector)
}

/// `irq_thread`'s task: the driver's loop wrapped so that each poll first
/// runs `irq_thread_check_affinity`.
struct IrqThread<F> {
    vector: u8,
    /// This task, known from its first poll.
    id: Option<TaskId>,
    /// The thread-affinity generation last applied (`IRQTF_AFFINITY`
    /// clear); `None` before the first poll.
    seen: Option<u32>,
    /// Arena-backed: the bottom half is spawned from driver
    /// probe and polled by the FRAME executor; its future
    /// storage must not key to the spawning domain. (Captures
    /// inside `f` remain the caller's.)
    inner: Pin<narf_lib::tcb_arena::TcbBox<F>>,
}

impl<F: Future<Output = ()>> Future for IrqThread<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // SAFETY: no field is moved out of the pinned
        // `IrqThread`; the future lives in its arena box for
        // its whole life, so projecting the pin to the fields
        // (structural pinning of `inner` only) is sound. The
        // scalar fields are `Unpin` bookkeeping.
        let this = unsafe { self.as_mut().get_unchecked_mut() };
        let vector = this.vector;
        let id = *this.id.get_or_insert_with(narf_scheduler::current_task_id);
        let generation = crate::affinity::thread_affinity_generation(vector);
        if this.seen != Some(generation) {
            this.seen = Some(generation);
            irq_thread_check_affinity(vector, id);
        }
        this.inner.as_mut().poll(cx)
    }
}

impl<F> Drop for IrqThread<F> {
    fn drop(&mut self) {
        let Some(me) = self.id else {
            return;
        };
        let vector = self.vector;
        THREADS.lock().retain(|v, id| !(v == vector && id == me));
    }
}

/// `irq_thread_check_affinity(desc, action)`: pin `task` to the vector's
/// effective CPU (`set_cpus_allowed_ptr(current, effective mask)`); without
/// one the task stays where it is. The scheduler moves the task once its
/// current poll returns.
fn irq_thread_check_affinity(vector: u8, task: TaskId) -> bool {
    // Retry a concurrent move once. Further moves have their own hotplug
    // pass or leave the generation changed for the thread's next poll.
    for _ in 0..2 {
        let generation = crate::affinity::thread_affinity_generation(vector);
        let Some(cpu) = irq_thread_cpu(vector) else {
            return true;
        };
        match crate::affinity::apply_thread_affinity(vector, task, cpu, generation) {
            Ok(false) => continue,
            Err(narf_scheduler::SetAffinityError::TaskNotFound) => return false,
            _ => return true,
        }
    }
    true
}

/// `setup_irq_thread` + `wake_up_process`: spawn `f`, the bottom half of
/// `vector`, as an irq thread (see the module documentation). It starts
/// pinned to the vector's effective CPU (the boot CPU before the vector is
/// started) with `IRQTF_AFFINITY` set, so its first poll re-checks.
#[track_caller]
pub fn spawn_irq_thread<F>(vector: u8, f: F) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    spawn_irq_thread_in_domain(vector, f, narf_lib::id::DomainId::FRAME)
}

/// [`spawn_irq_thread`] for a bottom half that declares a domain
/// (#4011 S4): the driver's loop runs each poll inside `domain`
/// (per poll, never across an await), while the affinity check
/// stays outside the scope. `FRAME` runs exactly as
/// [`spawn_irq_thread`].
#[track_caller]
pub fn spawn_irq_thread_in_domain<F>(vector: u8, f: F, domain: narf_lib::id::DomainId) -> TaskId
where
    F: Future<Output = ()> + Send + 'static,
{
    let cpu = irq_thread_cpu(vector).map_or(CpuId::BOOT, |c| CpuId(c as u32));
    let mut spec = TaskSpec::kernel_any().with_work_kind(WorkKind::KernelThread);
    spec.affinity = Affinity::pinned(cpu);
    let id = narf_scheduler::spawn_with_spec(
        IrqThread {
            vector,
            id: None,
            seen: None,
            // SAFETY: the future is never moved out of its arena
            // box; `Pin` is only ever projected to `Pin<&mut F>`.
            inner: unsafe {
                Pin::new_unchecked(narf_lib::tcb_arena::TcbBox::new(
                    narf_scheduler::domain_scope::DomainTask::new(f, domain),
                ))
            },
        },
        spec,
    );
    THREADS.lock().push((vector, id));
    id
}

/// The irq threads of `vector`.
pub fn irq_threads(vector: u8) -> Vec<TaskId> {
    THREADS
        .lock()
        .iter()
        .filter(|&(v, _)| v == vector)
        .map(|(_, id)| id)
        .collect()
}

/// Re-pin the irq threads of `vectors` to where each is delivered now.
pub fn follow_vectors(vectors: &[u8]) {
    if vectors.is_empty() {
        return;
    }
    let threads: Vec<(u8, TaskId)> = THREADS
        .lock()
        .iter()
        .filter(|(v, _)| vectors.contains(v))
        .collect();
    for (vector, id) in threads {
        // A task that ended before it was registered left its entry.
        if !irq_thread_check_affinity(vector, id) {
            THREADS.lock().retain(|v, t| !(v == vector && t == id));
        }
    }
}
