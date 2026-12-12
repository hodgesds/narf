// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Restartable sequences, as Linux v7.1 has them (`kernel/rseq.c`,
//! `include/linux/rseq.h`, `include/linux/rseq_entry.h`).
//!
//! A thread registers a `struct rseq` in its own memory. Before it returns
//! to user mode after it was switched, moved to another CPU or given another
//! concurrency id, the kernel writes its CPU, NUMA node and concurrency id
//! there; and if it was interrupted (or is being sent a signal) inside the
//! critical section that `rseq->rseq_cs` describes, it resumes at that
//! section's abort handler instead.
//!
//! The scheduler keeps what happened in the task's event word
//! (`narf_scheduler::rseq`); this module keeps the registration
//! ([`Registration`], in the task) and does the work on the way out:
//! [`exit_to_user_mode`] is called by `frame/` at every return to user mode,
//! and costs a load and a bit test when nothing is pending. On x86_64 it
//! takes Linux's `GENERIC_ENTRY` fast path first (`rseq_exit_user_update`);
//! on aarch64 it is the slow path (`rseq_slowpath_update_usr`), as there.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_scheduler::rseq as events;

use crate::syscall::TrapContext;

/// `ORIG_RSEQ_SIZE`: the original `struct rseq`, padding included.
pub const ORIG_RSEQ_SIZE: u32 = 32;
/// `offsetof(struct rseq, end)`: `AT_RSEQ_FEATURE_SIZE`.
pub const RSEQ_FEATURE_SIZE: u32 = 33;
/// `rseq_alloc_align()`: the feature size rounded up to a power of two,
/// `AT_RSEQ_ALIGN`.
pub const RSEQ_ALIGN: u32 = RSEQ_FEATURE_SIZE.next_power_of_two();
/// `RSEQ_FLAG_UNREGISTER`.
pub const RSEQ_FLAG_UNREGISTER: u32 = 1 << 0;
/// `RSEQ_FLAG_SLICE_EXT_DEFAULT_ON`, which Linux accepts whether or not it
/// has the slice extension (`RSEQ_FLAGS_SUPPORTED`).
pub const RSEQ_FLAG_SLICE_EXT_DEFAULT_ON: u32 = 1 << 1;
/// `RSEQ_CPU_ID_UNINITIALIZED`.
const CPU_ID_UNINITIALIZED: u32 = u32::MAX;

// `struct rseq` (`include/uapi/linux/rseq.h`).
const CPU_ID_START: u64 = 0;
const CPU_ID: u64 = 4;
const RSEQ_CS: u64 = 8;
const FLAGS: u64 = 16;
const NODE_ID: u64 = 20;
const MM_CID: u64 = 24;

// `struct rseq_cs`.
const CS_START_IP: u64 = 8;
const CS_POST_COMMIT_OFFSET: u64 = 16;
const CS_ABORT_IP: u64 = 24;

/// What the thread's `struct rseq` was last given (`struct rseq_ids`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ids {
    pub cpu: u32,
    pub node: u32,
    pub cid: u32,
}

/// A thread's registration (`task_struct::rseq` less the event word, which
/// the scheduler keeps). Written by the thread itself, and by fork before
/// the child runs; a tracer reads the address, length and signature.
#[derive(Debug)]
pub(crate) struct Registration {
    /// `rseq.usrptr`; 0 when unregistered.
    usrptr: AtomicU64,
    /// `rseq.len`.
    len: AtomicU32,
    /// `rseq.sig`.
    sig: AtomicU32,
    /// `TASK_SIZE` of the registering image: the limit for `rseq_cs` and
    /// `abort_ip`. Only an exec changes it, and an exec unregisters.
    task_size: AtomicU64,
    /// `rseq.ids`.
    ids_cpu: AtomicU32,
    ids_node: AtomicU32,
    ids_cid: AtomicU32,
    /// `rseq_signal_deliver` failed for the frame being built; whoever
    /// delivers it then applies `force_sigsegv`.
    signal_failed: AtomicBool,
}

impl Registration {
    pub(crate) const fn new() -> Self {
        Self {
            usrptr: AtomicU64::new(0),
            len: AtomicU32::new(0),
            sig: AtomicU32::new(0),
            task_size: AtomicU64::new(0),
            ids_cpu: AtomicU32::new(CPU_ID_UNINITIALIZED),
            ids_node: AtomicU32::new(0),
            ids_cid: AtomicU32::new(0),
            signal_failed: AtomicBool::new(false),
        }
    }

    #[inline]
    fn usrptr(&self) -> u64 {
        self.usrptr.load(Ordering::Relaxed)
    }

    fn ids(&self) -> Ids {
        Ids {
            cpu: self.ids_cpu.load(Ordering::Relaxed),
            node: self.ids_node.load(Ordering::Relaxed),
            cid: self.ids_cid.load(Ordering::Relaxed),
        }
    }

    fn set_ids(&self, ids: Ids) {
        self.ids_cpu.store(ids.cpu, Ordering::Relaxed);
        self.ids_node.store(ids.node, Ordering::Relaxed);
        self.ids_cid.store(ids.cid, Ordering::Relaxed);
    }

    /// `rseq_reset`'s part: no registration, ids uninitialised.
    fn reset(&self) {
        self.usrptr.store(0, Ordering::Relaxed);
        self.len.store(0, Ordering::Relaxed);
        self.sig.store(0, Ordering::Relaxed);
        self.task_size.store(0, Ordering::Relaxed);
        self.set_ids(Ids {
            cpu: CPU_ID_UNINITIALIZED,
            node: 0,
            cid: 0,
        });
        self.signal_failed.store(false, Ordering::Relaxed);
    }

    /// `t->rseq = current->rseq` of `rseq_fork`.
    fn copy_from(&self, other: &Registration) {
        self.usrptr.store(other.usrptr(), Ordering::Relaxed);
        self.len
            .store(other.len.load(Ordering::Relaxed), Ordering::Relaxed);
        self.sig
            .store(other.sig.load(Ordering::Relaxed), Ordering::Relaxed);
        self.task_size
            .store(other.task_size.load(Ordering::Relaxed), Ordering::Relaxed);
        self.set_ids(other.ids());
    }

    /// The address, length and signature (`ptrace_rseq_configuration`).
    pub(crate) fn config(&self) -> (u64, u32, u32) {
        (
            self.usrptr(),
            self.len.load(Ordering::Relaxed),
            self.sig.load(Ordering::Relaxed),
        )
    }
}

impl Default for Registration {
    fn default() -> Self {
        Self::new()
    }
}

// ── user memory ─────────────────────────────────────────────────────

fn get<const N: usize>(addr: u64) -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    // SAFETY: the running task's address space; the copy range-checks the
    // address and recovers from a fault.
    unsafe { crate::handlers::copy_from_user(&mut bytes, addr) }
        .ok()
        .map(|()| bytes)
}

fn get_u32(addr: u64) -> Option<u32> {
    get::<4>(addr).map(u32::from_ne_bytes)
}

fn get_u64(addr: u64) -> Option<u64> {
    get::<8>(addr).map(u64::from_ne_bytes)
}

fn put(addr: u64, bytes: &[u8]) -> bool {
    // SAFETY: as for `get`.
    unsafe { crate::handlers::copy_to_user(addr, bytes) }.is_ok()
}

fn put_pair(addr: u64, a: u32, b: u32) -> bool {
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&a.to_ne_bytes());
    bytes[4..].copy_from_slice(&b.to_ne_bytes());
    put(addr, &bytes)
}

/// `TASK_SIZE` of the running image: the IA-32 limit for an image with the
/// compat layout (`TIF_ADDR32`), else `TASK_SIZE_MAX`.
fn current_task_size() -> u64 {
    #[cfg(target_arch = "x86_64")]
    if crate::handlers::current_address_space().is_some_and(|a| a.is_compat32_layout()) {
        return narf_memory::AddressSpace::COMPAT32_TASK_SIZE;
    }
    crate::handlers::ACCESS_OK_LIMIT
}

// ── the critical section and the ids ────────────────────────────────

/// `rseq_update_user_cs`: `ip` is where the thread would resume. `Ok(None)`
/// leaves it there (the section was cleared, or `ip` is outside it);
/// `Ok(Some(abort_ip))` moves it to the abort handler; `Err` is a fault or
/// an invalid section, which is fatal to the thread.
fn update_user_cs(reg: &Registration, ip: u64, csaddr: u64) -> Result<Option<u64>, ()> {
    let task_size = reg.task_size.load(Ordering::Relaxed);
    if csaddr >= task_size {
        return Err(());
    }
    let start_ip = get_u64(csaddr + CS_START_IP).ok_or(())?;
    let offset = get_u64(csaddr + CS_POST_COMMIT_OFFSET).ok_or(())?;
    let abort_ip = get_u64(csaddr + CS_ABORT_IP).ok_or(())?;
    let rseq_cs = reg.usrptr() + RSEQ_CS;
    // "If outside, just clear the critical section."
    if ip.wrapping_sub(start_ip) >= offset {
        return if put(rseq_cs, &0u64.to_ne_bytes()) {
            Ok(None)
        } else {
            Err(())
        };
    }
    // In user space, and preceded by the registered signature, so that a
    // forged descriptor cannot redirect the thread to an arbitrary gadget.
    if abort_ip >= task_size || abort_ip < 4 {
        return Err(());
    }
    if get_u32(abort_ip - 4).ok_or(())? != reg.sig.load(Ordering::Relaxed) {
        return Err(());
    }
    if !put(rseq_cs, &0u64.to_ne_bytes()) {
        return Err(());
    }
    Ok(Some(abort_ip))
}

/// [`update_user_cs`] on a trap context's resume address.
fn update_user_cs_ctx(reg: &Registration, ctx: &mut dyn TrapContext, csaddr: u64) -> bool {
    match update_user_cs(reg, ctx.rip(), csaddr) {
        Ok(Some(abort_ip)) => {
            ctx.set_rip(abort_ip);
            true
        }
        Ok(None) => true,
        Err(()) => false,
    }
}

/// `rseq_set_ids_get_csaddr`: give the area `ids` and return its
/// `rseq_cs`. A V2 registration's read-only fields must still hold what the
/// kernel last wrote; anything else is fatal.
fn set_ids_get_csaddr(reg: &Registration, v2: bool, ids: Ids) -> Option<u64> {
    let usr = reg.usrptr();
    if v2 {
        let cached = reg.ids();
        let head = get::<8>(usr + CPU_ID_START)?;
        let tail = get::<8>(usr + NODE_ID)?;
        let word = |b: &[u8; 8], i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let cpu_id_start = word(&head, 0);
        if cpu_id_start != cached.cpu
            || word(&head, (CPU_ID - CPU_ID_START) as usize) != cpu_id_start
            || word(&tail, 0) != cached.node
            || word(&tail, (MM_CID - NODE_ID) as usize) != cached.cid
        {
            return None;
        }
    }
    if !put_pair(usr + CPU_ID_START, ids.cpu, ids.cpu)
        || !put_pair(usr + NODE_ID, ids.node, ids.cid)
    {
        return None;
    }
    let csaddr = get_u64(usr + RSEQ_CS)?;
    reg.set_ids(ids);
    Some(csaddr)
}

/// `rseq_update_usr`: the ids, then the critical section only when the
/// thread entered the kernel by an interrupt or exception (both
/// architectures have `GENERIC_IRQ_ENTRY`).
fn update_usr(
    reg: &Registration,
    ctx: &mut dyn TrapContext,
    v2: bool,
    user_irq: bool,
    ids: Ids,
) -> bool {
    let Some(csaddr) = set_ids_get_csaddr(reg, v2, ids) else {
        return false;
    };
    if !user_irq || csaddr == 0 {
        return true;
    }
    update_user_cs_ctx(reg, ctx, csaddr)
}

/// `rseq_exit_user_update`: with no id change (a V2 thread switched after
/// an interrupt), only the critical section needs a look.
#[cfg(target_arch = "x86_64")]
fn exit_user_update(reg: &Registration, ctx: &mut dyn TrapContext, word: u8, ids: Ids) -> bool {
    if word & events::IDS_CHANGED == 0 {
        let Some(csaddr) = get_u64(reg.usrptr() + RSEQ_CS) else {
            return false;
        };
        return csaddr == 0 || update_user_cs_ctx(reg, ctx, csaddr);
    }
    update_usr(
        reg,
        ctx,
        word & events::HAS_V2 != 0,
        word & events::USER_IRQ != 0,
        ids,
    )
}

/// The work of one return to user mode with `word` taken from the event
/// word. False: the thread must get SIGSEGV.
fn exit_work(reg: &Registration, ctx: &mut dyn TrapContext, word: u8, ids: Ids) -> bool {
    if reg.usrptr() == 0 {
        return true;
    }
    let v2 = word & events::HAS_V2 != 0;
    let user_irq = word & events::USER_IRQ != 0;
    // x86_64: the inline path, and on failure the slow path
    // (`rseq_slowpath_update_usr`) once more, as `exit_to_user_mode_loop`
    // runs it after the fast path asked for it.
    #[cfg(target_arch = "x86_64")]
    if exit_user_update(reg, ctx, word, ids) {
        return true;
    }
    update_usr(reg, ctx, v2, user_irq, ids)
}

/// This CPU's ids for `cputime`'s task, with interrupts masked.
fn ids_here(cputime: &narf_scheduler::TaskCputime) -> Ids {
    let cpu = narf_lib::percpu::current_cpu() as u32;
    Ids {
        cpu,
        node: crate::handlers::numa_node_for_cpu(cpu),
        cid: events::mm_cid_of(cputime),
    }
}

/// `force_sig(SIGSEGV)` on the way out: delivered before the thread runs
/// again, as `exit_to_user_mode_loop` delivers it on its next pass.
fn force_sigsegv_now(ctx: &mut dyn TrapContext) {
    crate::handlers::force_signal_frame_fault(ctx, 0);
}

/// The rseq part of every return to user mode (`exit_to_user_mode_loop`
/// with `rseq_exit_to_user_mode_restart`), around the scheduler's
/// [`narf_scheduler::stackful::finish_user_return`]: a switch there raises
/// the work this does, so the two loop until neither has any. Returns with
/// interrupts masked, the event word clear.
///
/// # Safety
/// Called only immediately before an architecture return to user mode on
/// the current task's kernel stack, with no locks or hard-IRQ guards held;
/// `ctx` is the frame the return restores. The caller keeps interrupts
/// masked from here through the final register restore.
pub unsafe fn exit_to_user_mode(ctx: &mut dyn TrapContext) {
    loop {
        // SAFETY: caller contract.
        unsafe { narf_scheduler::stackful::finish_user_return() };
        // SAFETY: the return path masks interrupts anyway; from here on the
        // event word cannot change under the check.
        unsafe { narf_arch::disable_interrupts() };
        let owner = crate::user_task::current_task_owner_ptr();
        // SAFETY: the running task's future owns its `Task` while it runs.
        let Some(task) = (unsafe { owner.as_ref() }) else {
            return;
        };
        if !events::pending(&task.cputime) {
            events::clear_events(&task.cputime);
            return;
        }
        let word = events::take(&task.cputime);
        let ids = ids_here(&task.cputime);
        // SAFETY: on the task's stack with no locks held (caller contract);
        // the user accesses below may fault and wait for a page.
        unsafe { narf_arch::enable_interrupts() };
        if !exit_work(&task.rseq, ctx, word, ids) {
            force_sigsegv_now(ctx);
        }
    }
}

/// The first return to user mode of a fork child: the same work, on the
/// state it starts from. A failure queues SIGSEGV, which it takes at its
/// first entry to the kernel.
pub(crate) fn first_entry(task: &crate::task::Task, state: *mut narf_scheduler::UserState) {
    let pending = narf_lib::sync::without_interrupts(|| {
        if !events::pending(&task.cputime) {
            events::clear_events(&task.cputime);
            return None;
        }
        Some((events::take(&task.cputime), ids_here(&task.cputime)))
    });
    let Some((word, ids)) = pending else {
        return;
    };
    // SAFETY: the child's own saved user state, which nothing else touches
    // before it runs.
    let Some(state) = (unsafe { state.as_mut() }) else {
        return;
    };
    let mut ctx = crate::syscall::UserStateCtx {
        state,
        args: crate::SyscallArgs::default(),
    };
    if !exit_work(&task.rseq, &mut ctx, word, ids) {
        force_sigsegv_queued(task.tid);
    }
    narf_lib::sync::without_interrupts(|| events::clear_events(&task.cputime));
}

/// `force_sig(SIGSEGV)`: SI_KERNEL, queued.
fn force_sigsegv_queued(task: u64) {
    const SIGSEGV: u32 = 11;
    const SI_KERNEL: i32 = 0x80;
    let mut raw = [0u8; 48];
    raw[0..4].copy_from_slice(&(SIGSEGV as i32).to_ne_bytes());
    raw[8..12].copy_from_slice(&SI_KERNEL.to_ne_bytes());
    crate::handlers::force_sig_raw(task, SIGSEGV, &raw, false);
}

// ── signals ─────────────────────────────────────────────────────────

/// `rseq_signal_deliver` for the signal frame being built: `ip` is where the
/// interrupted context resumes after the restart fixup; the frame saves the
/// address this returns. A V2 registration is looked at only when the
/// thread entered by an interrupt or exception, a legacy one always, and a
/// legacy one is then made to update its ids. A failure is reported to the
/// delivery, which applies `force_sigsegv` once the frame is in place
/// ([`take_signal_failure`]).
pub fn signal_frame_ip(ip: u64) -> u64 {
    let Some(task) = crate::task::task_get_local(crate::handlers::current_task_id()) else {
        return ip;
    };
    let word = task.cputime.rseq_events();
    let v2 = word & events::HAS_V2 != 0;
    let look = if v2 {
        word & events::USER_IRQ != 0
    } else {
        word & events::HAS_V1 != 0
    };
    if !look || task.rseq.usrptr() == 0 {
        return ip;
    }
    let reg = &task.rseq;
    let out = match get_u64(reg.usrptr() + RSEQ_CS) {
        Some(0) => Ok(None),
        Some(csaddr) => update_user_cs(reg, ip, csaddr),
        None => Err(()),
    };
    if !v2 {
        narf_lib::sync::without_interrupts(|| events::force_update(&task.cputime));
    }
    match out {
        Ok(Some(abort_ip)) => abort_ip,
        Ok(None) => ip,
        Err(()) => {
            reg.signal_failed.store(true, Ordering::Relaxed);
            ip
        }
    }
}

/// Whether [`signal_frame_ip`] failed for the frame just built; clears it.
pub(crate) fn take_signal_failure() -> bool {
    crate::task::task_get_local(crate::handlers::current_task_id())
        .is_some_and(|task| task.rseq.signal_failed.swap(false, Ordering::Relaxed))
}

// ── the system call ─────────────────────────────────────────────────

/// `rseq_length_valid`.
const fn length_valid(rseq: u64, len: u32) -> bool {
    if len < ORIG_RSEQ_SIZE {
        return false;
    }
    if len == ORIG_RSEQ_SIZE {
        return rseq % ORIG_RSEQ_SIZE as u64 == 0;
    }
    rseq % RSEQ_ALIGN as u64 == 0 && len >= RSEQ_FEATURE_SIZE
}

/// `rseq_reset_ids`: the area as an unregistered thread leaves it. A fault
/// is SIGSEGV as well as EFAULT.
fn reset_ids(task: &crate::task::Task) -> bool {
    let usr = task.rseq.usrptr();
    if put_pair(usr + CPU_ID_START, 0, CPU_ID_UNINITIALIZED) && put_pair(usr + NODE_ID, 0, 0) {
        return true;
    }
    force_sigsegv_queued(task.tid);
    false
}

/// `rseq_reset` of `task`: registration and events.
fn reset(task: &crate::task::Task) {
    narf_lib::sync::without_interrupts(|| {
        task.rseq.reset();
        events::reset(&task.cputime);
    });
}

/// `rseq_register`.
fn register(task: &crate::task::Task, rseq: u64, len: u32, sig: u32) -> Result<u64, i64> {
    use crate::errno::EFAULT;
    if !crate::handlers::access_ok(rseq, u64::from(len)) {
        return Err(EFAULT);
    }
    let version = if len > ORIG_RSEQ_SIZE { 2 } else { 1 };
    let flags: u32 = 0;
    // A non-null `rseq_cs` left by an earlier user of the area is cleared,
    // not refused: older libcs reuse areas without clearing them.
    let mut head = [0u8; 32];
    head[RSEQ_CS as usize..RSEQ_CS as usize + 8].copy_from_slice(&0u64.to_ne_bytes());
    head[FLAGS as usize..FLAGS as usize + 4].copy_from_slice(&flags.to_ne_bytes());
    head[CPU_ID_START as usize..CPU_ID_START as usize + 4]
        .copy_from_slice(&CPU_ID_UNINITIALIZED.to_ne_bytes());
    head[CPU_ID as usize..CPU_ID as usize + 4].copy_from_slice(&CPU_ID_UNINITIALIZED.to_ne_bytes());
    head[NODE_ID as usize..NODE_ID as usize + 4].copy_from_slice(&0u32.to_ne_bytes());
    head[MM_CID as usize..MM_CID as usize + 4].copy_from_slice(&0u32.to_ne_bytes());
    if !put(rseq + CPU_ID_START, &head[..28]) {
        return Err(EFAULT);
    }
    let reg = &task.rseq;
    narf_lib::sync::without_interrupts(|| {
        reg.usrptr.store(rseq, Ordering::Relaxed);
        reg.len.store(len, Ordering::Relaxed);
        reg.sig.store(sig, Ordering::Relaxed);
        reg.task_size.store(current_task_size(), Ordering::Relaxed);
        events::register(&task.cputime, version);
    });
    Ok(0)
}

/// `sys_rseq(rseq, rseq_len, flags, sig)` for the calling thread `task`.
fn rseq_syscall(
    task: &crate::task::Task,
    rseq: u64,
    len: u32,
    flags: u32,
    sig: u32,
) -> Result<u64, i64> {
    use crate::errno::{EBUSY, EFAULT, EINVAL, EPERM};
    let reg = &task.rseq;
    let (cur, cur_len, cur_sig) = reg.config();
    if flags & RSEQ_FLAG_UNREGISTER != 0 {
        // `rseq_unregister`.
        if flags & !RSEQ_FLAG_UNREGISTER != 0 || cur != rseq || cur == 0 || len != cur_len {
            return Err(EINVAL);
        }
        if sig != cur_sig {
            return Err(EPERM);
        }
        if !reset_ids(task) {
            return Err(EFAULT);
        }
        reset(task);
        return Ok(0);
    }
    if flags & !RSEQ_FLAG_SLICE_EXT_DEFAULT_ON != 0 {
        return Err(EINVAL);
    }
    if cur != 0 {
        // `rseq_reregister`.
        if cur != rseq || len != cur_len {
            return Err(EINVAL);
        }
        if sig != cur_sig {
            return Err(EPERM);
        }
        return Err(EBUSY);
    }
    if !length_valid(rseq, len) {
        return Err(EINVAL);
    }
    register(task, rseq, len, sig)
}

/// `rseq(2)`: the arguments as the system call passes them (`int flags`,
/// `u32 rseq_len` and `sig`: the low 32 bits).
pub(crate) fn sys_rseq(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let ret = match crate::task::task_get_local(crate::handlers::current_task_id()) {
        Some(task) => rseq_syscall(&task, a.arg0, a.arg1 as u32, a.arg2 as u32, a.arg3 as u32),
        None => Err(crate::errno::ENOSYS),
    };
    ctx.set_return(match ret {
        Ok(v) => crate::SyscallReturn::ok(v),
        Err(e) => crate::handlers::errno_ret(e),
    });
}

// ── fork, exec ──────────────────────────────────────────────────────

/// `rseq_fork`: a child that shares the address space starts unregistered
/// (its registration is new); any other keeps its parent's registration,
/// ids and events, so its first return to user mode updates the copy of the
/// area it got. Before the child can run.
pub(crate) fn fork(parent: u64, child: u64, clone_vm: bool) {
    if clone_vm {
        return;
    }
    let (Some(parent), Some(child)) = (
        crate::task::task_get_local(parent),
        crate::task::task_get(child),
    ) else {
        return;
    };
    child.rseq.copy_from(&parent.rseq);
    events::set(&child.cputime, parent.cputime.rseq_events());
}

/// `rseq_force_update` where `bprm_execve` begins: if the exec fails, the
/// thread's ids are written again on its way back.
pub(crate) fn exec_begin() {
    if let Some(task) = crate::task::task_get_local(crate::handlers::current_task_id()) {
        narf_lib::sync::without_interrupts(|| events::force_update(&task.cputime));
    }
}

/// `rseq_execve`: the new image starts unregistered.
pub(crate) fn exec_commit(task: u64) {
    if let Some(task) = crate::task::task_get_local(task) {
        reset(&task);
    }
}

// ── test hooks ──────────────────────────────────────────────────────

/// Test-only: unregister `task` without touching its area.
#[doc(hidden)]
pub(crate) fn __test_reset(task: u64) {
    if let Some(task) = crate::task::task_get(task) {
        reset(&task);
    }
}

/// Test-only: let `task`'s critical sections lie anywhere below `limit`.
#[doc(hidden)]
pub(crate) fn __test_set_task_size(task: u64, limit: u64) {
    if let Some(task) = crate::task::task_get(task) {
        task.rseq.task_size.store(limit, Ordering::Relaxed);
    }
}

/// Test-only: clear `task`'s events, keeping its registration.
#[doc(hidden)]
pub(crate) fn __test_clear_events(task: u64) {
    if let Some(task) = crate::task::task_get(task) {
        narf_lib::sync::without_interrupts(|| events::clear_events(&task.cputime));
    }
}

/// Test-only: the calling thread's registration as `(ptr, len, sig, ids)`.
#[doc(hidden)]
pub(crate) fn __test_current() -> Option<(u64, u32, u32, Ids)> {
    let task = crate::task::task_get_local(crate::handlers::current_task_id())?;
    let (ptr, len, sig) = task.rseq.config();
    Some((ptr, len, sig, task.rseq.ids()))
}

/// Test-only: run one return to user mode's work for a registration of the
/// area at `usrptr` with `sig`, whose cached ids are `cached`, and whose
/// critical sections may lie anywhere below `task_size`, given the event
/// `word`, the new `ids` and the resume address `ip`. Returns whether it
/// succeeded and where the thread would resume.
#[doc(hidden)]
pub(crate) fn __test_exit_work(
    usrptr: u64,
    sig: u32,
    task_size: u64,
    cached: Ids,
    word: u8,
    ids: Ids,
    ip: u64,
) -> (bool, u64) {
    let reg = Registration::new();
    reg.usrptr.store(usrptr, Ordering::Relaxed);
    reg.sig.store(sig, Ordering::Relaxed);
    reg.task_size.store(task_size, Ordering::Relaxed);
    reg.set_ids(cached);
    let mut ctx = IpOnly(ip, crate::SyscallArgs::default());
    let ok = exit_work(&reg, &mut ctx, word, ids);
    (ok, ctx.0)
}

/// Test-only: [`update_user_cs`] for the area at `usrptr`.
#[doc(hidden)]
pub(crate) fn __test_update_user_cs(
    usrptr: u64,
    sig: u32,
    task_size: u64,
    ip: u64,
    csaddr: u64,
) -> Result<Option<u64>, ()> {
    let reg = Registration::new();
    reg.usrptr.store(usrptr, Ordering::Relaxed);
    reg.sig.store(sig, Ordering::Relaxed);
    reg.task_size.store(task_size, Ordering::Relaxed);
    update_user_cs(&reg, ip, csaddr)
}

/// A trap context that is only a resume address, for the test hooks.
struct IpOnly(u64, crate::SyscallArgs);

impl TrapContext for IpOnly {
    fn args(&self) -> &crate::SyscallArgs {
        &self.1
    }
    fn set_return(&mut self, _ret: crate::SyscallReturn) {}
    fn user_rsp(&self) -> u64 {
        0
    }
    fn rip(&self) -> u64 {
        self.0
    }
    fn set_rip(&mut self, rip: u64) {
        self.0 = rip;
    }
    fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
        false
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `rseq_length_valid` and the auxv values that go with it.
    fn smoke_rseq_length_and_alignment() -> TestResult {
        if RSEQ_ALIGN != 64 || RSEQ_FEATURE_SIZE != 33 {
            return TestResult::Fail("AT_RSEQ_ALIGN is 64 and AT_RSEQ_FEATURE_SIZE 33");
        }
        let cases = [
            (0x1000, 31, false),
            (0x1020, 32, true),
            (0x1010, 32, false),
            (0x1040, 33, true),
            (0x1020, 33, false),
            (0x1040, 64, true),
        ];
        for (ptr, len, want) in cases {
            if length_valid(ptr, len) != want {
                return TestResult::Fail("rseq_length_valid differs from Linux");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/rseq", smoke_rseq_length_and_alignment);
}
