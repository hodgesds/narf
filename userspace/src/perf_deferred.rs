// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for portions of this file:
// - kernel/unwind/deferred.c (GPL-2.0)
// - kernel/unwind/user.c (GPL-2.0)
// - kernel/events/core.c (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The cookie of an entry to the kernel
// (get_cookie, unwind_deferred_request, unwind_reset_info), the walk
// (unwind_user) and the record (perf_callchain_deferred_output) are adapted
// from those files. Perf is the only user here, so a task keeps one word in
// place of a mask of callbacks and a list of them.

//! `defer_callchain` and `defer_output`: the user's part of a call chain, taken
//! when the task goes back to user mode.
//!
//! A sample that wants the user's frames asks for them with [`request`] and
//! holds the cookie it gets. All samples of one stay in the kernel get the same
//! cookie. Before the task is in user mode again, [`finish_user_return`] or
//! [`tell_frames`] walks its stack, which then may take page faults, and
//! writes one `PERF_RECORD_CALLCHAIN_DEFERRED` with that cookie and the frames
//! to every event with `defer_output` that hears of the task.

use super::callchain::{frame_pointer, is_compat};
use super::{copy_from_user, flush_samples_of, records, SAMPLE_CPU_SLOTS};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use narf_interrupts::InterruptedUserState;
use narf_linux_perf_uapi::{
    PerfEventAttr, PERF_ATTR_FLAG_BPF_EVENT, PERF_ATTR_FLAG_COMM, PERF_ATTR_FLAG_COMM_EXEC,
    PERF_ATTR_FLAG_CONTEXT_SWITCH, PERF_ATTR_FLAG_DEFER_CALLCHAIN, PERF_ATTR_FLAG_DEFER_OUTPUT,
    PERF_ATTR_FLAG_KSYMBOL, PERF_ATTR_FLAG_MMAP, PERF_ATTR_FLAG_MMAP2, PERF_ATTR_FLAG_MMAP_DATA,
    PERF_ATTR_FLAG_TASK, PERF_ATTR_FLAG_TEXT_POKE,
};

/// `CONFIG_UNWIND_USER`: only x86 selects it. Elsewhere samples have the user's
/// part themselves, whatever `defer_callchain` says.
pub(super) const ENABLED: bool = cfg!(target_arch = "x86_64");

/// `UNWIND_MAX_ENTRIES`: what fits in a page with `struct unwind_cache`.
const MAX_ENTRIES: usize = (4096 - 16) / 8;

/// An event with `defer_callchain` has been opened.
static IN_USE: AtomicBool = AtomicBool::new(false);

/// `unwind_ctx_ctr`: the count in the last cookie that each CPU gave.
static COUNTS: [AtomicU32; SAMPLE_CPU_SLOTS] = [const { AtomicU32::new(0) }; SAMPLE_CPU_SLOTS];

/// `struct unwind_task_info`: what a task owes on its way back to user mode.
///
/// 0 without a request since it entered the kernel. Otherwise `union
/// unwind_task_id`, a CPU number plus one and that CPU's count, with
/// [`PENDING`] while the frames are still to be told.
#[derive(Debug, Default)]
pub(crate) struct Unwind(AtomicU64);

/// `UNWIND_PENDING`, in the top bit of the half that holds the CPU.
const PENDING: u64 = 1 << 31;

impl Unwind {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// `get_cookie` and the rest of `unwind_deferred_request`, on `cpu`, whose
    /// counter `count` is, with interrupts masked. An NMI may come at any point:
    /// the first one to store its cookie wins, and the others take that one.
    fn request(&self, cpu: usize, count: &AtomicU32) -> u64 {
        let known = self.0.load(Ordering::Acquire);
        if known != 0 {
            return known & !PENDING;
        }
        // "LSB is always set to ensure 0 is an invalid value"
        let next = count.load(Ordering::Relaxed).wrapping_add(2) | 1;
        let cookie = (cpu as u64 + 1) | (u64::from(next) << 32);
        match self
            .0
            .compare_exchange(0, cookie | PENDING, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {
                count.store(next, Ordering::Relaxed);
                cookie
            }
            Err(known) => known & !PENDING,
        }
    }

    /// The cookie whose frames are to be told now, which they are after this.
    fn take_pending(&self) -> Option<u64> {
        let before = self.0.fetch_and(!PENDING, Ordering::AcqRel);
        (before & PENDING != 0).then_some(before & !PENDING)
    }

    /// `unwind_reset_info`: the next request is one of another entry to the
    /// kernel. `false`, and nothing is done, when frames are still to be told.
    fn reset(&self) -> bool {
        let known = self.0.load(Ordering::Acquire);
        known == 0
            || (known & PENDING == 0
                && self
                    .0
                    .compare_exchange(known, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok())
    }
}

/// The CPU that gave `cookie`.
fn cpu_of(cookie: u64) -> usize {
    (cookie as u32).saturating_sub(1) as usize
}

/// An event with `attr` is being opened.
pub(super) fn note_open(attr: &PerfEventAttr) {
    if ENABLED && attr.flags & PERF_ATTR_FLAG_DEFER_CALLCHAIN != 0 {
        IN_USE.store(true, Ordering::Release);
    }
}

/// `unwind_deferred_request` for the running task, whose user registers the
/// caller has found. The cookie, or 0 for a task that does not go back to user
/// mode. For any context, an NMI too.
pub(super) fn request() -> u64 {
    narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu();
        let Some(count) = COUNTS.get(cpu) else {
            return 0;
        };
        crate::task::with_running_task(|task| {
            // "current->flags & (PF_KTHREAD | PF_EXITING)"
            if task.perf_exited.load(Ordering::Acquire) {
                0
            } else {
                task.unwind.request(cpu, count)
            }
        })
        .unwrap_or(0)
    })
}

/// The running task is about to return to user mode, with interrupts masked and
/// nothing else left to do. Tell the user's frames that samples of this entry
/// to the kernel refer to. Whether interrupts were on meanwhile, so that there
/// may be something else to do again.
///
/// # Safety
/// As the scheduler's `finish_user_return`: on the task's kernel stack, with no
/// lock held.
pub unsafe fn finish_user_return() -> bool {
    if !IN_USE.load(Ordering::Relaxed) {
        return false;
    }
    crate::task::with_running_task(|task| {
        if task.unwind.reset() {
            return false;
        }
        // SAFETY: the caller's contract. Reading the stack may sleep.
        unsafe { narf_arch::enable_interrupts() };
        tell_pending(&task.unwind, task.tid);
        // SAFETY: as the caller had them.
        unsafe { narf_arch::disable_interrupts() };
        true
    })
    .unwrap_or(false)
}

/// The running task is about to get a signal, whose frame changes its user
/// registers (`get_signal`: "if (unlikely(task_work_pending(current)))
/// task_work_run();"), or has given up its events and is about to give up its
/// address space (`unwind_deferred_task_exit`). In process context, with no lock
/// held.
pub(crate) fn tell_frames() {
    if IN_USE.load(Ordering::Relaxed) {
        let _ = crate::task::with_running_task(|task| tell_pending(&task.unwind, task.tid));
    }
}

/// `process_unwind_deferred` for the running task `tid`.
fn tell_pending(unwind: &Unwind, tid: u64) {
    let Some(cookie) = unwind.take_pending() else {
        return;
    };
    // "From here on out, the callback must always be called, even if it's just
    // an empty trace."
    let mut frames = Vec::new();
    // 0: the kernel stack pointer of no interrupted entry code.
    if let Some(user) = crate::user_task::interrupted_task_user_regs(0) {
        unwind_user(
            &user,
            // SAFETY: in process context of the task that has the addresses.
            &mut |at, saved| unsafe { copy_from_user(saved, at) }.is_ok(),
            &mut frames,
        );
    }
    // The samples with the cookie come first, as they do in Linux, whose
    // overflow handler writes them itself. They are of the CPU that gave it and
    // of this one, but for a task that has been on a third since.
    flush_samples_of([narf_lib::percpu::current_cpu(), cpu_of(cookie)]);
    records::on_deferred_callchain(tid, cookie, &frames);
}

/// `unwind_user`: the interrupted instruction and the return addresses of the
/// frames up from there. `read` fills its buffer from a user address or returns
/// `false`, which ends the walk.
fn unwind_user(
    user: &InterruptedUserState,
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
    frames: &mut Vec<u64>,
) {
    let word: u64 = if is_compat(user) { 4 } else { 8 };
    let (mut ip, mut sp, mut fp) = (user.ip, user.sp, frame_pointer(user));
    if frames.try_reserve(MAX_ENTRIES).is_err() {
        return;
    }
    loop {
        frames.push(ip);
        if frames.len() >= MAX_ENTRIES || fp < sp {
            return;
        }
        // unwind_user_next_common: "Get the Canonical Frame Address (CFA)",
        // "Make sure that stack is not going in wrong direction" and "Make sure
        // that the address is word aligned".
        let cfa = fp.wrapping_add(2 * word);
        if cfa <= sp || cfa & (word - 1) != 0 {
            return;
        }
        let mut saved = [0u8; 16];
        let saved = &mut saved[..2 * word as usize];
        if !read(fp, saved) {
            return;
        }
        let (next, address) = saved.split_at(word as usize);
        fp = word_of(next);
        ip = word_of(address);
        sp = cfa;
    }
}

/// A little-endian word of 4 or 8 bytes.
fn word_of(bytes: &[u8]) -> u64 {
    (bytes.iter().rev()).fold(0, |word, &byte| (word << 8) | u64::from(byte))
}

/// Whether an event with `attr` hears what the tasks on its CPU do
/// (`is_sb_event`, for one that is not a task's).
pub(super) fn is_side_band(attr: &PerfEventAttr) -> bool {
    const SIDE_BAND: u64 = PERF_ATTR_FLAG_MMAP
        | PERF_ATTR_FLAG_MMAP_DATA
        | PERF_ATTR_FLAG_MMAP2
        | PERF_ATTR_FLAG_COMM
        | PERF_ATTR_FLAG_COMM_EXEC
        | PERF_ATTR_FLAG_TASK
        | PERF_ATTR_FLAG_KSYMBOL
        | PERF_ATTR_FLAG_CONTEXT_SWITCH
        | PERF_ATTR_FLAG_TEXT_POKE
        | PERF_ATTR_FLAG_BPF_EVENT;
    attr.flags & SIDE_BAND != 0
}

/// Whether an event with `attr` wants the records (`perf_callchain_deferred_output`).
pub(super) fn wants_output(attr: &PerfEventAttr) -> bool {
    attr.flags & PERF_ATTR_FLAG_DEFER_OUTPUT != 0
}

// ── Tests ───────────────────────────────────────────────────────────

/// [`records::on_deferred_callchain`] as the task that the test plays.
#[cfg(feature = "kernel-test")]
pub(crate) fn tell_for_test(cookie: u64, frames: &[u64]) {
    records::on_deferred_callchain(super::current_task_id(), cookie, frames);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// One entry to the kernel has one cookie and one record; the next has
    /// others.
    fn smoke_perf_deferred_cookie() -> TestResult {
        let unwind = Unwind::new();
        let count = AtomicU32::new(0);
        let first = unwind.request(3, &count);
        if first != 4 | (3 << 32) || unwind.request(3, &count) != first {
            return TestResult::Fail("an entry to the kernel does not have one cookie");
        }
        if cpu_of(first) != 3 {
            return TestResult::Fail("a cookie does not tell its CPU");
        }
        // It may be on another CPU by now.
        if unwind.request(5, &AtomicU32::new(0)) != first || unwind.reset() {
            return TestResult::Fail("a request was forgotten before it was served");
        }
        if unwind.take_pending() != Some(first) || unwind.take_pending().is_some() {
            return TestResult::Fail("the frames of a request are not told once");
        }
        // "Is this already queued or executed"
        if unwind.request(3, &count) != first || unwind.take_pending().is_some() {
            return TestResult::Fail("a later sample of the same entry had the frames told again");
        }
        if !unwind.reset() || !unwind.reset() {
            return TestResult::Fail("a served request was kept");
        }
        let second = unwind.request(3, &count);
        if second != 4 | (5 << 32) || unwind.take_pending() != Some(second) {
            return TestResult::Fail("the next entry does not have a cookie of its own");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_deferred_cookie);

    /// User registers of code at `0x40_0000`.
    fn user_state(sp: u64, fp: u64) -> InterruptedUserState {
        let mut regs = [0; 34];
        #[cfg(target_arch = "x86_64")]
        {
            regs[6] = fp;
            regs[7] = sp;
            regs[10] = u64::from(narf_arch::x86_64::segments::USER_CS);
        }
        #[cfg(target_arch = "aarch64")]
        {
            regs[29] = fp;
            regs[31] = sp;
        }
        InterruptedUserState {
            user: true,
            abi: 1,
            ip: 0x40_0000,
            sp,
            regs,
        }
    }

    /// The walk of `user` over `memory`, which is at `0x1000`.
    fn walk(user: &InterruptedUserState, memory: &[u8]) -> Vec<u64> {
        let mut frames = Vec::new();
        unwind_user(
            user,
            &mut |at, saved| {
                let bytes = at
                    .checked_sub(0x1000)
                    .and_then(|from| usize::try_from(from).ok())
                    .and_then(|from| memory.get(from..from.checked_add(saved.len())?));
                bytes.map(|bytes| saved.copy_from_slice(bytes)).is_some()
            },
            &mut frames,
        );
        frames
    }

    /// `unwind_user` goes up the stack in aligned steps, and no further than
    /// can be read.
    fn smoke_perf_deferred_walk() -> TestResult {
        const IP: u64 = 0x40_0000;
        let mut memory = [0u8; 0x40];
        for (word, value) in [0x1020, 0xAAA, 0, 0, 0x1100, 0xBBB].into_iter().enumerate() {
            memory[word * 8..word * 8 + 8].copy_from_slice(&u64::to_le_bytes(value));
        }
        if walk(&user_state(0x1000, 0x1000), &memory) != [IP, 0xAAA, 0xBBB] {
            return TestResult::Fail("the callers are not the return addresses of the frames");
        }
        // A frame pointer below the stack pointer, or not aligned.
        if walk(&user_state(0x1008, 0x1000), &memory) != [IP]
            || walk(&user_state(0x1000, 0x1004), &memory) != [IP]
        {
            return TestResult::Fail("a frame that cannot be one was used");
        }
        // Back to the first frame, which lies below the last.
        memory[0x20..0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        if walk(&user_state(0x1000, 0x1000), &memory) != [IP, 0xAAA, 0xBBB] {
            return TestResult::Fail("the walk went down the stack");
        }
        // As many frames as there is memory for.
        let mut deep = alloc::vec![0u8; 0x4000];
        for frame in 0..0x400usize {
            let next = 0x1000 + (frame as u64 + 1) * 16;
            deep[frame * 16..frame * 16 + 8].copy_from_slice(&next.to_le_bytes());
        }
        if walk(&user_state(0x1000, 0x1000), &deep).len() != MAX_ENTRIES {
            return TestResult::Fail("the walk has no limit");
        }
        #[cfg(target_arch = "x86_64")]
        {
            let mut memory = [0u8; 0x20];
            for (word, value) in [0x1010u32, 0xAAA, 0, 0, 0, 0xBBB].into_iter().enumerate() {
                memory[word * 4..word * 4 + 4].copy_from_slice(&value.to_le_bytes());
            }
            let mut user = user_state(0x1000, 0x1000);
            user.regs[10] = u64::from(narf_arch::x86_64::segments::USER32_CS);
            if walk(&user, &memory) != [IP, 0xAAA, 0xBBB] {
                return TestResult::Fail("a 32-bit task's frames were not walked");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", smoke_perf_deferred_walk);
}
