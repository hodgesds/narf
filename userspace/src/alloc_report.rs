// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/page_alloc.c (`warn_alloc`, `check_alloc_stall_warn`,
// `warn_alloc_show_mem`), mm/oom_kill.c (`dump_header`, `dump_tasks`, `out_of_memory`),
// kernel/cgroup/cpuset.c (`cpuset_print_current_mems_allowed`).

//! What the kernel log is told of an allocation for which there is no memory: who asked
//! for what, how it came to that, and the state of memory. When that is said is decided in
//! `narf_memory::slowpath`.
//!
//! The lines are those of Linux, but for the name of the cpuset, which is not to be had
//! without a lock that the caller may hold.

use core::fmt::{self, Write};

use narf_filesystem::show_mem::{show_mem, show_slab_if_large, show_stack};
use narf_memory::hugetlb::memory_nodes;
use narf_memory::reclaim::Constraint;
use narf_memory::slowpath::{Request, Trouble};
use narf_scheduler::TaskId;

/// Gives the log whole lines, however small the pieces are that they are written in.
struct Lines {
    line: [u8; 1024],
    len: usize,
}

impl Lines {
    const fn new() -> Self {
        Self {
            line: [0; 1024],
            len: 0,
        }
    }

    fn flush(&mut self) {
        if let Ok(line) = core::str::from_utf8(&self.line[..self.len]) {
            let _ = narf_console::Writer.write_str(line);
        }
        self.len = 0;
    }
}

impl Write for Lines {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for part in text.split_inclusive('\n') {
            if self.len + part.len() > self.line.len() {
                self.flush();
            }
            let Some(room) = self.line.get_mut(self.len..self.len + part.len()) else {
                let _ = narf_console::Writer.write_str(part);
                continue;
            };
            room.copy_from_slice(part.as_bytes());
            self.len += part.len();
            if part.ends_with('\n') {
                self.flush();
            }
        }
        Ok(())
    }
}

/// Nodes as `%*pbl` shows them: `0-1,3`.
struct NodeList(u64);

impl fmt::Display for NodeList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut left = self.0;
        let mut separator = "";
        while left != 0 {
            let first = left.trailing_zeros();
            let count = (left >> first).trailing_ones();
            let last = first + count - 1;
            write!(f, "{separator}{first}")?;
            if last != first {
                write!(f, "-{last}")?;
            }
            separator = ",";
            // The bits up to `last`, all of them if that is the highest.
            left &= !(u64::MAX >> (63 - last));
        }
        Ok(())
    }
}

/// The name of a task.
struct Comm {
    bytes: [u8; 16],
    len: usize,
}

impl Comm {
    fn of(task: u64) -> Self {
        let mut bytes = [0; 16];
        let len = crate::handlers::proc_comm_of_task_into(task, &mut bytes);
        Self { bytes, len }
    }
}

/// `kernel` for a task of the kernel, which has none.
impl fmt::Display for Comm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match core::str::from_utf8(&self.bytes[..self.len]) {
            Ok(name) if !name.is_empty() => f.write_str(name),
            _ => f.write_str("kernel"),
        }
    }
}

/// The task that asks.
struct Asker {
    task: u64,
    comm: Comm,
    /// The nodes that its cpuset allows.
    nodes: u64,
}

impl Asker {
    /// Whose allocation `request` is.
    fn of(request: Request) -> Self {
        let task = asking_task(request);
        Self {
            task,
            comm: Comm::of(task),
            nodes: crate::handlers::cpuset_nodes(task) & memory_nodes(),
        }
    }
}

/// The task whose allocation `request` is: kswapd has processes killed for others.
pub(crate) fn asking_task(request: Request) -> u64 {
    match request.task {
        0 => crate::handlers::current_task_id(),
        task => task,
    }
}

/// How it came to that, and the state of the nodes in `nodes`.
fn show_state(out: &mut dyn Write, asker: &Asker, nodes: u64, request: Request) -> fmt::Result {
    writeln!(
        out,
        "CPU: {} PID: {} Comm: {}",
        narf_lib::percpu::current_cpu(),
        asker.task,
        asker.comm
    )?;
    show_stack(out)?;
    show_mem(out, nodes, request.low)
}

/// `dump_tasks`: the processes that can be chosen for a shortage with `constraint`, and what
/// they have.
fn show_tasks(out: &mut dyn Write, constraint: Constraint) -> fmt::Result {
    writeln!(out, "Tasks state (memory values in pages):")?;
    writeln!(
        out,
        "[  pid  ]   uid  tgid total_vm      rss rss_anon rss_file rss_shmem pgtables_bytes \
         swapents oom_score_adj name"
    )?;
    let mut result = Ok(());
    crate::task::for_each_identity(|task, pid| {
        // Each process once, and neither `init` nor the kernel (`oom_unkillable_task`).
        if pid <= 1
            || crate::handlers::proc_pid_to_tid(pid) != task
            || !crate::oom::may_use_nodes(task, constraint)
        {
            return true;
        }
        let Some(space) = narf_scheduler::address_space_of_live(TaskId(task)) else {
            return true;
        };
        let stats = space.memory_stats();
        let shared = stats.shared_resident_pages;
        result = writeln!(
            out,
            "[{pid:>7}] {:>5} {pid:>5} {:>8} {:>8} {:>8} {:>8} {:>9} {:>8} {:>8}         {:>5} {}",
            crate::cred::read(task, |cred| cred.ids.uid),
            stats.mapped_bytes / narf_memory::PAGE_SIZE,
            stats.resident_pages,
            stats.resident_pages.saturating_sub(shared),
            shared.saturating_sub(stats.shmem_resident_pages),
            stats.shmem_resident_pages,
            space.page_table_frames() as u64 * narf_memory::PAGE_SIZE,
            stats.swapped_pages,
            crate::proc_task::oom_score_adj(task),
            Comm::of(task)
        );
        result.is_ok()
    });
    result
}

/// `dump_header`: before the OOM killer ends a process, or the kernel, for a shortage with
/// `constraint`.
fn show_oom(out: &mut dyn Write, request: Request, constraint: Constraint) -> fmt::Result {
    let asker = Asker::of(request);
    writeln!(
        out,
        "{} invoked oom-killer: gfp_mask={}, order={}, oom_score_adj={}",
        asker.comm,
        request.flags,
        request.order,
        crate::proc_task::oom_score_adj(asker.task)
    )?;
    show_state(out, &asker, asker.nodes, request)?;
    show_slab_if_large(out)?;
    if narf_filesystem::procfs::sys_vm::oom_dump_tasks() {
        show_tasks(out, constraint)?;
    }
    Ok(())
}

/// `warn_alloc` and `check_alloc_stall_warn`. No policy limits memory of the kernel, so
/// there is no node mask.
fn show_refusal(
    out: &mut dyn Write,
    what: fmt::Arguments<'_>,
    separator: &str,
    request: Request,
) -> fmt::Result {
    let asker = Asker::of(request);
    writeln!(
        out,
        "{}: {what} order:{}, mode:{}{separator} nodemask=(null),mems_allowed={}",
        asker.comm,
        request.order,
        request.flags,
        NodeList(asker.nodes)
    )?;
    // Whoever is about to end may have memory of every node (`warn_alloc_show_mem`).
    let ends = crate::handlers::current_task_fatal_signal_pending()
        || crate::handlers::current_process_exiting();
    let nodes = if ends { u64::MAX } else { asker.nodes };
    show_state(out, &asker, nodes, request)
}

fn write_report(out: &mut dyn Write, trouble: Trouble, request: Request) -> fmt::Result {
    match trouble {
        Trouble::Stall(seconds) => show_refusal(
            out,
            format_args!("page allocation stall for {seconds} secs:"),
            "",
            request,
        ),
        Trouble::Failure => {
            show_refusal(out, format_args!("page allocation failure:"), ",", request)
        }
        Trouble::Deadlock => {
            show_oom(out, request, Constraint::None)?;
            writeln!(out, "Out of memory and no killable processes...")
        }
    }
}

/// Tell the log of an allocation. With nobody left to kill for it the kernel panics.
#[cold]
pub fn report(trouble: Trouble, request: Request) {
    let _ = write_report(&mut Lines::new(), trouble, request);
    if trouble == Trouble::Deadlock {
        panic!("System is deadlocked on memory");
    }
}

/// `dump_header` in the log, for the choice that the OOM killer is about to make.
#[cold]
pub(crate) fn report_oom(constraint: Constraint) {
    let _ = show_oom(&mut Lines::new(), narf_memory::oom::request(), constraint);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use alloc::string::{String, ToString};

    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_memory::context::AllocFlags;

    use super::*;

    /// Each report begins with who asked for what, and goes on with the stack and the state
    /// of memory. That of the end of the kernel is written here, but not acted on.
    fn smoke_alloc_report_says_who_what_and_why() -> TestResult {
        let request = Request {
            order: 2,
            flags: AllocFlags::NO_FS,
            low: false,
            task: 0,
        };
        for (trouble, says, last) in [
            (
                Trouble::Stall(11),
                ": page allocation stall for 11 secs: order:2, mode:0x1(NOFS) \
                 nodemask=(null),mems_allowed=0",
                " pages reserved",
            ),
            (
                Trouble::Failure,
                ": page allocation failure: order:2, mode:0x1(NOFS), \
                 nodemask=(null),mems_allowed=0",
                " pages reserved",
            ),
            (
                Trouble::Deadlock,
                " invoked oom-killer: gfp_mask=0x1(NOFS), order=2, oom_score_adj=",
                "Out of memory and no killable processes...",
            ),
        ] {
            let mut text = String::new();
            if write_report(&mut text, trouble, request).is_err() {
                return TestResult::Fail("a report was not written");
            }
            let mut lines = text.lines();
            if !lines.next().is_some_and(|line| line.contains(says)) {
                return TestResult::Fail("a report does not say what was asked for");
            }
            if !lines.next().is_some_and(|line| line.starts_with("CPU: "))
                || lines.next() != Some("Call Trace:")
                // The function that wrote it at least.
                || !lines.next().is_some_and(|line| line.starts_with(' '))
                || !lines.any(|line| line == "Mem-Info:")
            {
                return TestResult::Fail("a report has no stack or no state of memory");
            }
            // The processes are of use to who asks why one of them was killed.
            let has_table = text.contains("\nTasks state (memory values in pages):\n");
            let wants_table =
                trouble == Trouble::Deadlock && narf_filesystem::procfs::sys_vm::oom_dump_tasks();
            if has_table != wants_table {
                return TestResult::Fail("the table of the processes is in the wrong report");
            }
            if !text.lines().last().is_some_and(|line| line.contains(last)) {
                return TestResult::Fail("a report ends too early");
            }
        }
        for (nodes, shown) in [(0, ""), (0b1, "0"), (0b1011, "0-1,3"), (u64::MAX, "0-63")] {
            if NodeList(nodes).to_string() != shown {
                return TestResult::Fail("a list of nodes is not as in Linux");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/alloc_report",
        smoke_alloc_report_says_who_what_and_why
    );
}
