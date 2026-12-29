// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: mm/util.c (`__vm_enough_memory`), mm/mmap.c
// (`reserve_mem_notifier`), lib/ratelimit.c (`___ratelimit`), fs/drop_caches.c
// (`drop_caches_sysctl_handler`).

//! The lines that `vm.overcommit_memory` writes to the kernel log: which program it
//! refused how much, ten in five seconds at most (`pr_warn_ratelimited`), and a
//! reserve that memory hotplug set anew. And who wrote to `vm.drop_caches`.
//!
//! A refusal comes with the lock of an address space or of a file held, which a
//! slow console must not prolong. What the line says is kept, and written as soon
//! as this CPU holds no lock.

use core::fmt::Write;

use narf_console::PriorityWriter;
use narf_lib::deferred_wake::{raise_work, set_work, Work};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::commit::{install_current_task, CurrentTask, Message};

use crate::proc_identity::Comm;

/// `DEFAULT_RATELIMIT_INTERVAL` and `DEFAULT_RATELIMIT_BURST`.
const INTERVAL_NS: u64 = 5_000_000_000;
const BURST: u32 = 10;

/// A refusal that is to be logged.
#[derive(Clone, Copy)]
struct Refused {
    pid: u64,
    comm: Option<Comm>,
    bytes: u64,
    /// How many were kept back before it.
    suppressed: u32,
}

/// `task_pid_nr` and `comm` of the current task.
fn current_task() -> (u64, Option<Comm>) {
    use crate::handlers::{current_task_id, task_to_linux_tid_raw, task_to_pid_raw};

    let task = current_task_id();
    let pid = task_to_linux_tid_raw(task).or_else(|| task_to_pid_raw(task));
    let comm = crate::proc_identity::read(task, |state| state.comm).flatten();
    (pid.unwrap_or(task), comm)
}

impl Refused {
    /// The current task was refused `bytes`.
    fn now(bytes: u64) -> Self {
        let (pid, comm) = current_task();
        Self {
            pid,
            comm,
            bytes,
            suppressed: 0,
        }
    }

    fn write(&self, log: &mut impl Write) {
        if self.suppressed != 0 {
            let _ = writeln!(
                log,
                "__vm_enough_memory: {} callbacks suppressed",
                self.suppressed
            );
        }
        let _ = writeln!(
            log,
            "__vm_enough_memory: pid: {}, comm: {}, bytes: {} not enough memory for the allocation",
            self.pid,
            self.comm.as_ref().map_or("", Comm::as_str),
            self.bytes,
        );
    }
}

/// `struct ratelimit_state`, with what was let through and is not written yet.
struct Lines {
    /// When the five seconds began; 0 before the first line.
    begin: u64,
    printed: u32,
    missed: u32,
    waiting: [Option<Refused>; BURST as usize],
}

impl Lines {
    const fn new() -> Self {
        Self {
            begin: 0,
            printed: 0,
            missed: 0,
            waiting: [None; BURST as usize],
        }
    }

    /// `___ratelimit` at the time `now`: whether `refused` is kept to be written.
    fn add(&mut self, now: u64, mut refused: Refused) -> bool {
        if self.begin == 0 || now.saturating_sub(self.begin) > INTERVAL_NS {
            self.begin = now.max(1);
            self.printed = 0;
            refused.suppressed = core::mem::take(&mut self.missed);
        }
        let place = self.waiting.iter_mut().find(|place| place.is_none());
        match place {
            Some(place) if self.printed < BURST => {
                self.printed += 1;
                *place = Some(refused);
                true
            }
            _ => {
                self.missed += 1 + refused.suppressed;
                false
            }
        }
    }

    /// The first one that waits.
    fn take(&mut self) -> Option<Refused> {
        let first = self.waiting[0].take();
        self.waiting.rotate_left(1);
        first
    }
}

static LINES: IrqSafeSpinLock<Lines> = IrqSafeSpinLock::new(Lines::new());

/// Write what waits. Called with no lock held.
fn write_waiting() {
    loop {
        let Some(refused) = LINES.lock().take() else {
            return;
        };
        refused.write(&mut PriorityWriter::<4>);
    }
}

fn log(message: Message) {
    match message {
        Message::Refused { bytes } => {
            let refused = Refused::now(bytes);
            if !LINES.lock().add(narf_time::monotonic_ns(), refused) {
                return;
            }
            if narf_lib::context::in_irq() || narf_memory::context::may_hold_spinlock() {
                raise_work(Work::CommitLog);
            } else {
                write_waiting();
            }
        }
        Message::ReserveReset { name, kbytes } => {
            let _ = writeln!(PriorityWriter::<6>, "{name} reset to {kbytes}");
        }
        Message::DroppedCaches { what } => {
            let (pid, comm) = current_task();
            let comm = comm.as_ref().map_or("", Comm::as_str);
            let _ = writeln!(PriorityWriter::<6>, "{comm} ({pid}): drop_caches: {what}");
        }
    }
}

/// Tell `vm.overcommit_memory` about the current task, and have its lines written.
/// Called once at boot.
pub fn install() {
    set_work(Work::CommitLog, write_waiting);
    install_current_task(CurrentTask {
        // Whom `vm.admin_reserve_kbytes` is for.
        is_admin: || crate::handlers::capable(crate::handlers::CAP_SYS_ADMIN),
        total_vm: || crate::handlers::active_user_as().map(|space| space.total_vm_hint()),
        log,
    });
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::string::String;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Ten lines in five seconds, and then how many there were more.
    fn smoke_commit_log_is_rate_limited() -> TestResult {
        let refused = |bytes| Refused {
            pid: 7,
            comm: Some(Comm::new("greedy")),
            bytes,
            suppressed: 0,
        };
        let mut lines = Lines::new();
        let kept = (0..13).filter(|i| lines.add(1000 + i, refused(4096 + i)));
        if kept.count() != BURST as usize {
            return TestResult::Fail("not ten refusals in five seconds are logged");
        }
        let mut text = String::new();
        if let Some(first) = lines.take() {
            first.write(&mut text);
        }
        if text
            != "__vm_enough_memory: pid: 7, comm: greedy, bytes: 4096 not enough memory for the allocation\n"
        {
            return TestResult::Fail("the line of a refusal is not Linux's");
        }
        while lines.take().is_some() {}
        text.clear();
        if lines.add(INTERVAL_NS, refused(1)) || !lines.add(2 * INTERVAL_NS, refused(2)) {
            return TestResult::Fail("the limit does not begin anew after five seconds");
        }
        if let Some(next) = lines.take() {
            next.write(&mut text);
        }
        if !text.starts_with("__vm_enough_memory: 4 callbacks suppressed\n")
            || !text.ends_with("bytes: 2 not enough memory for the allocation\n")
        {
            return TestResult::Fail("the refusals that were kept back are not counted");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/commit_log", smoke_commit_log_is_rate_limited);

    /// A refusal gets its line, though it comes under a lock.
    fn smoke_commit_log_names_a_refusal() -> TestResult {
        // Earlier tests may have had their ten.
        write_waiting();
        *LINES.lock() = Lines::new();
        let seq = narf_console::klog::next_seq();
        let pages = narf_memory::frame::stats().total as u64
            + narf_memory::swap::total_swap_pages()
            + 12_345;
        let mode = narf_memory::reclaim::overcommit_mode();
        narf_memory::reclaim::set_overcommit_mode(0);
        let refused = {
            let lock = IrqSafeSpinLock::new(());
            let _held = lock.lock();
            narf_memory::commit::Committed::new().charge(pages, None)
        };
        narf_memory::reclaim::set_overcommit_mode(mode as u8);
        write_waiting();
        *LINES.lock() = Lines::new();
        let log = narf_console::klog::text_since(seq);
        let mut end = String::new();
        let _ = write!(
            end,
            "bytes: {} not enough memory for the allocation",
            pages * narf_memory::PAGE_SIZE
        );
        let found = String::from_utf8_lossy(&log)
            .lines()
            .any(|line| line.contains("__vm_enough_memory: pid: ") && line.contains(&end));
        if refused.is_ok() || !found {
            return TestResult::Fail("the kernel log does not name what was refused");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/commit_log", smoke_commit_log_names_a_refusal);
}
