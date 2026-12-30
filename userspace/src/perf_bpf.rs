// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2008-2009 Red Hat, Inc., Ingo Molnar
// Copyright (c) 2011-2015 PLUMgrid, http://plumgrid.com
// Linux sources for portions of this file:
// - kernel/events/core.c (GPL-2.0)
// - kernel/trace/bpf_trace.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-25. Which program an event takes and in which order
// that is checked (perf_event_set_bpf_handler, __perf_event_set_bpf_prog), when
// the program runs and what it decides (bpf_overflow_handler), what a program
// may read of an event (perf_event_read_local) and which event takes its output
// (__bpf_perf_event_output) are adapted from those files. An overflow handler
// of NARF has an event's id and no reference, so the programs are in a table.

//! BPF programs of events: those that run at an overflow, and what programs of
//! any type do with events.
//!
//! [`allows`] runs where the overflow happens, on x86 in an NMI. It finds the
//! program by the event's id in lists that never change; a writer puts another
//! list in place and frees the old one, with the program, after the last look
//! ([`inflight`]). An event takes its own out before it goes away.

use super::callchain::program::{program_context, Place};
use super::*;
use alloc::string::String;
use narf_bpf::inflight;
use narf_bpf::interp::Outcome;
use narf_bpf::perf::{Chain, PerfOps, Raw, Site};
use narf_bpf::prog::{BpfProg, BPF_PROG_TYPE_PERF_EVENT, BPF_PROG_TYPE_TRACEPOINT};
use narf_lib::percpu::current_cpu;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tracepoint::TaskInfo;
use narf_linux_perf_uapi::{PERF_ATTR_FLAG_PRECISE_IP_MASK, PERF_COUNT_SW_BPF_OUTPUT};
#[cfg(feature = "kernel-test")]
#[path = "perf_bpf_tests.rs"]
mod tests;

// ── Where a program was called ──────────────────────────────────────

/// The place of a program of a tracepoint or an event.
pub(super) struct CallSite<'a> {
    place: Place<'a>,
    /// Whom its samples are about, if not the running task.
    who: Option<TaskInfo>,
    /// The event that overflowed.
    event: Option<&'a PerfEventFile>,
    cookie: u64,
}

impl<'a> CallSite<'a> {
    /// Of a tracepoint that `who` hit at `place`.
    pub(super) fn of_hit(place: Place<'a>, who: TaskInfo, cookie: u64) -> Self {
        Self {
            place,
            who: Some(who),
            event: None,
            cookie,
        }
    }
}

impl Site for CallSite<'_> {
    fn stack(&self, chain: Chain, max: u32, each: &mut dyn FnMut(u32, u64)) -> u32 {
        match (chain, self.event) {
            (Chain::Kernel, _) => self.place.kernel_chain(max, each),
            (Chain::User, _) => self.place.user_chain(max, each),
            (Chain::Sample, Some(event)) => self.place.sample_chain(&event.attr, max, each),
            (Chain::Sample, None) => 0,
        }
    }

    fn knows_user(&self) -> bool {
        self.place.knows_user()
    }

    fn samples_chain(&self) -> bool {
        self.event
            .is_some_and(|event| event.attr.sample_type & PERF_SAMPLE_CALLCHAIN != 0)
    }

    fn output(&self, event: &dyn FileOps, raw: &mut Raw<'_>) -> Result<(), i64> {
        output_to(event, self.place, self.who, raw)
    }

    fn own_value(&self) -> Result<[u64; 3], i64> {
        self.event.ok_or(EINVAL)?.read_here()
    }

    fn cookie(&self) -> u64 {
        self.cookie
    }
}

/// The place of all other programs: the code that runs them.
struct Here;

impl Here {
    /// Of the caller of the function with the frame pointer `frame`, which the
    /// walks read while that function runs.
    fn place(frame: u64) -> Place<'static> {
        // perf_fetch_caller_regs.
        Place::Running(callchain::Site { frame, skip: 1 })
    }
}

impl Site for Here {
    fn stack(&self, chain: Chain, max: u32, each: &mut dyn FnMut(u32, u64)) -> u32 {
        let place = Self::place(trace::frame_pointer());
        let found = match chain {
            Chain::Kernel => place.kernel_chain(max, each),
            Chain::User => place.user_chain(max, each),
            Chain::Sample => 0,
        };
        // Keep the walk from being a tail call, which leaves no frame.
        core::hint::black_box(found)
    }

    fn output(&self, event: &dyn FileOps, raw: &mut Raw<'_>) -> Result<(), i64> {
        let place = Self::place(trace::frame_pointer());
        // As in `stack`.
        core::hint::black_box(output_to(event, place, None, raw))
    }
}

/// `__bpf_perf_event_output`, from the event on.
fn output_to(
    event: &dyn FileOps,
    place: Place<'_>,
    who: Option<TaskInfo>,
    raw: &mut Raw<'_>,
) -> Result<(), i64> {
    let event = event_of(event).ok_or(EINVAL)?;
    if !event.takes_output() {
        return Err(EINVAL);
    }
    let who = who.unwrap_or_else(trace::running_task);
    if !event.is_on(current_cpu(), who.task) {
        return Err(EOPNOTSUPP);
    }
    // perf_sample_save_raw_data: "if (!(event->attr.sample_type &
    // PERF_SAMPLE_RAW)) return;"
    let raw_bytes = if event.attr.sample_type & PERF_SAMPLE_RAW != 0 {
        perf_raw_bytes(raw.size().max(1))
    } else {
        0
    };
    // More than the 16-bit size of a record says, whatever else is in it.
    if 8 + raw_bytes > usize::from(u16::MAX) {
        return Err(E2BIG);
    }
    event.output_room(8 + raw_bytes)?;
    trace::output::stage(event, place, &who, raw)
}

fn event_of(file: &dyn FileOps) -> Option<&PerfEventFile> {
    file.as_any()?.downcast_ref::<PerfEventFile>()
}

struct Ops;

impl PerfOps for Ops {
    /// `perf_event_fd_array_get_ptr`: "ee = ERR_PTR(-EOPNOTSUPP); perf_file =
    /// perf_event_get(fd); ... if (perf_event_read_local(event, &value, NULL,
    /// NULL) == -EOPNOTSUPP) goto err_out;".
    fn admit(&self, file: &TcbArc<dyn FileOps>) -> Result<(), i64> {
        let event = as_perf_event(file).ok_or(EBADF)?;
        if event.attr.flags & PERF_ATTR_FLAG_INHERIT != 0 {
            return Err(EOPNOTSUPP);
        }
        if event.takes_output() && !trace::output::ensure_outputs(Needs::of(&event.attr)) {
            return Err(ENOMEM);
        }
        Ok(())
    }

    fn read(&self, event: &dyn FileOps) -> Result<[u64; 3], i64> {
        event_of(event).ok_or(EINVAL)?.read_here()
    }

    fn here(&self) -> &dyn Site {
        &Here
    }
}

/// Let programs reach perf events.
pub(crate) fn install() {
    static OPS: Ops = Ops;
    narf_bpf::perf::set_ops(&OPS);
}

// ── The programs of events ──────────────────────────────────────────

/// An event with a program.
#[derive(Clone, Copy)]
struct EventRef(core::ptr::NonNull<PerfEventFile>);

// SAFETY: the event behind the pointer is shared between CPUs like any
// `TcbArc<PerfEventFile>`, and is used only as `EventRef::get` allows.
unsafe impl Send for EventRef {}
// SAFETY: as above.
unsafe impl Sync for EventRef {}

impl EventRef {
    /// # Safety
    /// The caller found this in a list that it may look at ([`list_of`]) and
    /// does not use the result any longer than the list.
    unsafe fn get(&self) -> &PerfEventFile {
        // SAFETY: `PerfEventFile::drop` detaches the program, which waits for
        // every look, before any of the event goes.
        unsafe { self.0.as_ref() }
    }
}

/// `event->prog` and `event->bpf_cookie`.
#[derive(Clone)]
struct Attached {
    id: u64,
    event: EventRef,
    prog: Arc<BpfProg>,
    cookie: u64,
}

const BUCKET_COUNT: usize = 256;
/// Each a list, or null for an empty one. Its content never changes.
static BUCKETS: [AtomicPtr<Vec<Attached>>; BUCKET_COUNT] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; BUCKET_COUNT];
/// How many there are in all lists.
static ATTACHED: AtomicUsize = AtomicUsize::new(0);
/// Who holds it replaces lists. No handler takes it.
static WRITER: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

fn bucket(id: u64) -> &'static AtomicPtr<Vec<Attached>> {
    &BUCKETS[id as usize % BUCKET_COUNT]
}

/// The list that the event `id` is in, if it has a program.
///
/// # Safety
/// The caller holds the result of [`inflight::enter`] or the lock [`WRITER`],
/// and does so while it uses the list.
unsafe fn list_of<'a>(id: u64) -> &'a [Attached] {
    let list = bucket(id).load(Ordering::SeqCst);
    // SAFETY: a list that is not null came out of a `Box`, and `edit` frees it
    // only after it took it out, with the lock held, and every look that may
    // have found it is over.
    unsafe { list.as_ref() }.map_or(&[], Vec::as_slice)
}

/// Replace the list of the event `id` by what `change` makes of it, unless that
/// fails.
fn edit(id: u64, change: impl FnOnce(&mut Vec<Attached>) -> Result<(), i64>) -> Result<(), i64> {
    let old = {
        let _writer = WRITER.lock();
        // SAFETY: the lock is held.
        let mut list = unsafe { list_of(id) }.to_vec();
        let before = list.len();
        change(&mut list)?;
        // Wraps to a subtraction.
        ATTACHED.fetch_add(list.len().wrapping_sub(before), Ordering::Release);
        let new = if list.is_empty() {
            core::ptr::null_mut()
        } else {
            Box::into_raw(Box::new(list))
        };
        bucket(id).swap(new, Ordering::SeqCst)
    };
    if !old.is_null() {
        inflight::quiesce();
        // SAFETY: it came out of a `Box`, the swap took it out of the only place
        // that names it, and nobody looks at it any more.
        drop(unsafe { Box::from_raw(old) });
    }
    Ok(())
}

/// `event->prog = prog; event->bpf_cookie = bpf_cookie;`.
fn attach(event: &PerfEventFile, prog: Arc<BpfProg>, cookie: u64) -> Result<(), i64> {
    let id = event.id;
    // So that a refused program does not go with the lock held.
    let _kept = Arc::clone(&prog);
    edit(id, |list| {
        if list.iter().any(|attached| attached.id == id) {
            return Err(EEXIST);
        }
        list.push(Attached {
            id,
            event: EventRef(core::ptr::NonNull::from(event)),
            prog,
            cookie,
        });
        Ok(())
    })
}

/// `perf_event_free_bpf_prog` for the event `id`, whether it has a program or
/// not. No program of it runs any more after this.
fn detach(id: u64) {
    if ATTACHED.load(Ordering::Acquire) == 0 {
        return;
    }
    // An error: it has none.
    let _ = edit(id, |list| {
        let at = list
            .iter()
            .position(|attached| attached.id == id)
            .ok_or(ENOENT)?;
        list.swap_remove(at);
        Ok(())
    });
}

/// `event->prog`, whatever the event is of.
pub(super) fn program_of(event: &PerfEventFile) -> Option<Arc<BpfProg>> {
    if event.trace.is_some() {
        return trace::program_of(event);
    }
    let _writer = WRITER.lock();
    // SAFETY: the lock is held.
    unsafe { list_of(event.id) }
        .iter()
        .find(|attached| attached.id == event.id)
        .map(|attached| Arc::clone(&attached.prog))
}

/// `event->tp_event->tp->name`, for an event of a tracepoint that has one:
/// `narf-tracing`'s own events have none.
pub(super) fn tracepoint_name(event: &PerfEventFile) -> Option<String> {
    u16::try_from(event.attr.config)
        .ok()
        .and_then(narf_lib::tracepoint::format::name_of)
        .map(|(_, name)| name)
}

/// `perf_event_free_bpf_prog`.
pub(super) fn free_program(event: &PerfEventFile) {
    if event.trace.is_some() {
        trace::detach_program(event.attr.config, event.id);
    } else {
        detach(event.id);
    }
}

/// Whether an event with `attr` lets its program walk the stack: it is not exact,
/// or its samples have both parts of the chain.
fn has_chain_for_stacks(attr: &PerfEventAttr) -> bool {
    attr.flags & PERF_ATTR_FLAG_PRECISE_IP_MASK == 0
        || (attr.sample_type & PERF_SAMPLE_CALLCHAIN != 0
            && attr.flags
                & (PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL | PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER)
                == 0)
}

/// `__perf_event_set_bpf_prog`.
///
/// # Errors
/// A positive errno.
pub(super) fn set_program(
    event: &PerfEventFile,
    prog: Arc<BpfProg>,
    cookie: u64,
) -> Result<(), i64> {
    // "if (!perf_event_is_tracing(event)) return perf_event_set_bpf_handler(
    // event, prog, bpf_cookie);"
    if event.trace.is_none() {
        if program_of(event).is_some() {
            return Err(EEXIST);
        }
        if prog.linux_prog_type() != Some(BPF_PROG_TYPE_PERF_EVENT) {
            return Err(EINVAL);
        }
        // "On perf_event with precise_ip, calling bpf_get_stack() may trigger
        // unwinder warnings and occasional crashes. bpf_get_[stack|stackid]
        // works around this issue by using callchain attached to
        // perf_sample_data. If the perf_event does not full (kernel and user)
        // callchain attached to perf_sample_data, do not allow attaching BPF
        // program that calls bpf_get_[stack|stackid]."
        if prog.walks_stack() && !has_chain_for_stacks(&event.attr) {
            return Err(EPROTO);
        }
        return attach(event, prog, cookie);
    }
    // A hit runs its programs where it is, with interrupts masked, so none that
    // sleeps.
    if prog.context() != narf_bpf_verifier::kfunc::Context::Atomic {
        return Err(EINVAL);
    }
    let format = u16::try_from(event.attr.config)
        .ok()
        .and_then(narf_lib::tracepoint::format::describe);
    match (format, prog.linux_prog_type()) {
        (Some(format), Some(BPF_PROG_TYPE_TRACEPOINT)) => {
            // "if (prog->aux->max_ctx_offset > off) return -EACCES;"
            if prog.max_ctx_offset() > format.fields_end() {
                return Err(EACCES);
            }
            // The programs take locks that have these tracepoints.
            // LINUX-GAP: Linux's maps can fail to lock instead.
            if format.system == "lock" {
                return Err(EINVAL);
            }
        }
        // One of `narf-tracing`'s own events.
        (None, None | Some(BPF_PROG_TYPE_RAW_TRACEPOINT | BPF_PROG_TYPE_TRACING)) => {}
        _ => return Err(EINVAL),
    }
    trace::attach_program(event, prog, cookie)
}

/// `bpf_overflow_handler`: run the program of the event `id`, if it has one, for
/// an overflow that ended `period` and is about `addr`. Whether the overflow
/// goes on to a sample, to the event's budget and to its signal; it has been
/// accounted for the throttle in any case. `ip`: as [`program_context`].
///
/// For the overflow's handler, with interrupts masked or in an NMI, and within
/// the registers that it interrupted.
#[inline]
pub(super) fn allows(id: u64, period: u64, ip: Option<u64>, addr: u64) -> bool {
    ATTACHED.load(Ordering::Relaxed) == 0 || run_program(id, period, ip, addr)
}

/// [`allows`] for the event at `fd_num` of the current task.
#[cfg(feature = "kernel-test")]
pub(crate) fn allows_for_test(fd_num: u32, period: u64, addr: u64) -> Option<bool> {
    let ops = fd::with_table(current_task_id(), |table| {
        table.get(fd_num).map(|entry| entry.ops.clone())
    })
    .flatten()?;
    let id = as_perf_event(&ops)?.id;
    Some(narf_lib::sync::without_interrupts(|| {
        allows(id, period, None, addr)
    }))
}

#[inline(never)]
fn run_program(id: u64, period: u64, ip: Option<u64>, addr: u64) -> bool {
    let _look = inflight::enter();
    // SAFETY: `_look` lasts until the end.
    let Some(attached) = unsafe { list_of(id) }
        .iter()
        .find(|attached| attached.id == id)
    else {
        return true;
    };
    // "if (unlikely(__this_cpu_inc_return(bpf_prog_active) != 1)) goto out;",
    // with ret = 0.
    let Some(_active) = narf_bpf::perf::activate() else {
        return false;
    };
    // SAFETY: as above.
    let event = unsafe { attached.event.get() };
    let switches =
        event.attr.type_ == PERF_TYPE_SOFTWARE && swevent::in_scheduler(event.attr.config);
    let site = CallSite {
        place: if switches {
            Place::Switch
        } else {
            Place::Interrupted
        },
        who: None,
        event: Some(event),
        cookie: attached.cookie,
    };
    let context = program_context(ip, period, addr);
    match attached.prog.run_perf_event(&context, &site) {
        Some(Outcome::Returned(value)) => value as u32 != 0,
        // A program that could not run to its end decides nothing.
        Some(Outcome::Trapped(_)) | None => true,
    }
}

// ── What programs do with events ────────────────────────────────────

impl PerfEventFile {
    /// Whether programs can write samples to the event.
    fn takes_output(&self) -> bool {
        self.attr.type_ == PERF_TYPE_SOFTWARE && self.attr.config == PERF_COUNT_SW_BPF_OUTPUT
    }

    /// `event->oncpu == cpu`, for a software event and while `task` runs on
    /// `cpu`, this CPU.
    fn is_on(&self, cpu: usize, task: u64) -> bool {
        if !self.enabled.load(Ordering::Acquire)
            || self.scheduling_error.load(Ordering::Acquire)
            || self.is_detached()
            || (self.target_cpu() >= 0 && self.target_cpu() as usize != cpu)
        {
            return false;
        }
        if self.is_cgroup_event() {
            // Without the lock there is no telling, and a sample too many does
            // no harm.
            return self
                .sched
                .try_lock()
                .is_none_or(|state| state.ctx_task[cpu] != NO_TASK);
        }
        let target = self.target_task();
        target == u64::MAX || target == task
    }

    /// `__perf_output_begin` for a sample of at least `size` bytes: `ENOSPC` if
    /// the ring cannot take it now, which is counted there as lost.
    ///
    /// Only what is certain without waiting for a lock. Else the record finds no
    /// room when it is written, and is counted then. That goes for an event whose
    /// records go to the ring of another one too.
    fn output_room(&self, size: usize) -> Result<(), i64> {
        if self
            .output_target
            .try_lock()
            .is_none_or(|target| target.is_some())
        {
            return Ok(());
        }
        let Some(slot) = self.mmap.try_lock() else {
            return Ok(());
        };
        let ring = slot.as_ref().ok_or(ENOSPC)?;
        let data_size = ring.data_size();
        if data_size == 0 {
            return Err(ENOSPC);
        }
        let head = ring.head.load(Ordering::Relaxed);
        let tail = ring.read_u64_acquire(PERF_MMAP_DATA_TAIL_OFFSET);
        let (from, to) = if self.write_backward() {
            (tail, head)
        } else {
            (head, tail)
        };
        // ring_buffer_has_space.
        let space = to.wrapping_sub(from).wrapping_sub(1) & (data_size - 1);
        if ring.paused.load(Ordering::Acquire) || (!ring.overwrite && space < size as u64) {
            ring.lost.fetch_add(1, Ordering::AcqRel);
            self.lost_samples.fetch_add(1, Ordering::Relaxed);
            return Err(ENOSPC);
        }
        Ok(())
    }

    /// "goto fail;" in `__perf_output_begin`, for a sample that found no room
    /// before it got to the ring. The ring does not hear of it if somebody has it
    /// locked, or if it is another event's.
    pub(super) fn count_lost_output(&self) {
        self.lost_samples.fetch_add(1, Ordering::Relaxed);
        if let Some(Some(ring)) = self.mmap.try_lock().as_deref() {
            ring.lost.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// `perf_event_read_local`: the count of the event, which is on this CPU, and
    /// how long it was enabled and ran. For any context.
    ///
    /// # Errors
    /// `EOPNOTSUPP` for an event that children inherit, `EINVAL` for one of
    /// another task or CPU, and `EBUSY` for a pinned one that is not on, or when
    /// this interrupted whoever has the locks that it takes.
    fn read_here(&self) -> Result<[u64; 3], i64> {
        if self.attr.flags & PERF_ATTR_FLAG_INHERIT != 0 {
            return Err(EOPNOTSUPP);
        }
        narf_lib::sync::without_interrupts(|| {
            let cpu = current_cpu();
            let target = self.target_task();
            let here = if target == u64::MAX || self.is_cgroup_event() {
                self.target_cpu() == cpu as i32
            } else {
                target == current_task_id()
            };
            if !here {
                return Err(EINVAL);
            }
            let state = narf_bpf::nmi::try_lock(&self.sched).ok_or(EBUSY)?;
            let on = if self.is_slot_event() {
                state.slots[cpu].is_some()
            } else {
                self.enabled.load(Ordering::Acquire)
            };
            if self.is_pinned() && !on {
                return Err(EBUSY);
            }
            let (time_enabled, time_running) = state.times.read(narf_time::local_clock());
            let mut value = self.count_accumulated.load(Ordering::Acquire);
            if let Some(slot) = state.slots[cpu].as_ref().filter(|_| self.is_slot_event()) {
                value = value.wrapping_add(self.slot_count_here(cpu, slot)?);
            } else if on && !self.is_slot_event() {
                let raw = if self.is_cgroup_clock() {
                    time_running
                } else {
                    // The code that the program was called in may hold a lock
                    // that this wants.
                    self.try_unheld_count().ok_or(EBUSY)?
                };
                value = value.wrapping_add(self.since_base(state.hold.count(raw)));
            }
            Ok([value, time_enabled, time_running])
        })
    }

    /// `event->pmu->read(event)` for the event's counter `slot` of this CPU,
    /// `cpu`: what it counted that is not in `count_accumulated`.
    #[cfg(target_arch = "x86_64")]
    fn slot_count_here(&self, cpu: usize, slot: &Slot<ArchCounter>) -> Result<u64, i64> {
        if self.sample_period.load(Ordering::Acquire) != 0 {
            return Ok(
                narf_arch::x86_64::pmu::slot_count(cpu, x86_sample_slot(&slot.counter))
                    .wrapping_sub(slot.prev),
            );
        }
        // The lock that `slot_delta` takes for a topdown event.
        let saved = self
            .topdown_leader()
            .map(|leader| leader.topdown_saved.try_lock().is_some());
        if saved == Some(false) {
            return Err(EBUSY);
        }
        Ok(self.slot_delta(slot))
    }

    #[cfg(target_arch = "aarch64")]
    fn slot_count_here(&self, _cpu: usize, slot: &Slot<ArchCounter>) -> Result<u64, i64> {
        use narf_arch::aarch64::pmu;
        let _ = pmu::update(&slot.counter);
        Ok(pmu::count(&slot.counter).wrapping_sub(slot.prev))
    }
}
