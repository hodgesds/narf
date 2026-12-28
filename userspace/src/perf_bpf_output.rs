// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/trace/bpf_trace.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. Which event takes a sample and what is in it
// (__bpf_perf_event_output) is adapted from that file. Linux writes the sample
// to the ring from the program; NARF stages it and writes the record as soon as
// the CPU holds no lock.

//! `bpf_perf_event_output`: samples that programs write.
//!
//! A program runs in any context, an NMI too, and its sample may be longer than
//! a slot of the counters' staging ring. So each CPU has two rings of the same
//! layout as the one for tracepoints: one for programs that an NMI runs and one
//! for all others, which run with interrupts masked while they write. Each has
//! one writer at a time and is emptied with the tracepoints' ([`super::drain`]).

use super::*;
use narf_bpf::perf::Raw;
use narf_linux_perf_uapi::perf_sample_record_bytes;

/// Words of a ring, 256 KiB. A power of two.
const WORDS: usize = 1 << 15;

#[repr(align(64))]
struct Outputs {
    ring: AtomicPtr<u64>,
    /// For a sample that holds more of the context than its address.
    context: AtomicPtr<TraceContext>,
    /// Words written and read, ever.
    head: AtomicU64,
    tail: AtomicU64,
    /// A program is writing (`bpf_trace_nest_level`).
    writing: AtomicBool,
    /// Somebody empties the ring.
    reading: AtomicBool,
}

/// Of each CPU, for the programs outside of an NMI and for those in one.
static OUTPUTS: [[Outputs; 2]; MAX_CPUS] = [const {
    [const {
        Outputs {
            ring: AtomicPtr::new(core::ptr::null_mut()),
            context: AtomicPtr::new(core::ptr::null_mut()),
            head: AtomicU64::new(0),
            tail: AtomicU64::new(0),
            writing: AtomicBool::new(false),
            reading: AtomicBool::new(false),
        }
    }; 2]
}; MAX_CPUS];

/// Allocate, on every CPU that can run, what outputs to an event with `needs`
/// take. Nobody takes it back.
pub(in crate::perf_event) fn ensure_outputs(needs: Needs) -> bool {
    let Ok(ring) = core::alloc::Layout::array::<u64>(WORDS) else {
        return false;
    };
    let context = core::alloc::Layout::new::<TraceContext>();
    install();
    ensure_reader();
    OUTPUTS
        .iter()
        .take(narf_lib::smp::cpu_id_bound())
        .flatten()
        .all(|outputs| {
            ensure(&outputs.ring, ring) && (!needs.any() || ensure(&outputs.context, context))
        })
}

/// Stage a sample of `event` with `raw` in it, about the running code at `place`
/// and the task `who`.
///
/// # Errors
/// `EBUSY` for a program that interrupted another one here, `E2BIG` for a sample
/// that no record can hold, `ENOSPC` without room.
pub(in crate::perf_event) fn stage(
    event: &PerfEventFile,
    place: Place<'_>,
    who: &TaskInfo,
    raw: &mut Raw<'_>,
) -> Result<(), i64> {
    without_interrupts(|| {
        let cpu = current_cpu();
        let outputs = OUTPUTS
            .get(cpu)
            .map(|pair| &pair[usize::from(narf_interrupts::in_nmi())])
            .ok_or(ENOSPC)?;
        if outputs.writing.swap(true, Ordering::AcqRel) {
            return Err(EBUSY);
        }
        // SAFETY: published by `ensure_outputs`, never freed, and `writing` is
        // this caller's, which gives it to nobody else.
        let context = unsafe { outputs.context.load(Ordering::Acquire).as_mut() };
        let needs = Needs::of(&event.attr);
        let ip = place.ip();
        let mut words = [0; reads::WORDS];
        let staged = Staged {
            event: event.id,
            task: who.task,
            pid: who.tgid as u32,
            tid: who.pid as u32,
            time: narf_time::local_clock(),
            clock_time: if event.clock.is_counter_clock() {
                0
            } else {
                event.clock.now()
            },
            cgroup: captured_cgroup_id(who.task),
            // perf_sample_data_init(sd, 0, 0).
            period: 0,
            samples: 1,
            flags: OUTPUT | if place.user_mode() { USER_MODE } else { 0 },
            ip,
            // No output is about an address.
            code_page_size: needs.pages(ip, 0).code_page_size,
            share: place.share(context, needs),
            reads: reads::read_now(event, who.task, &mut words),
            raw: &[],
        };
        // LINUX-GAP: a program of Linux gets no error for a sample that is longer
        // than the size in the record's header can say.
        let result = if staged.record_bytes(event, raw.size()).is_none() {
            Err(E2BIG)
        } else if outputs.write(&staged, raw) {
            Ok(())
        } else {
            Err(ENOSPC)
        };
        outputs.writing.store(false, Ordering::Release);
        match result {
            // irq_work_queue(&handle->event->pending_irq), if it comes to that.
            Ok(()) => announce(cpu, EMPTY_RING),
            Err(ENOSPC) => event.count_lost_output(),
            Err(_) => {}
        }
        result
    })
}

/// The bytes of the record of a sample in `context` with `raw` bytes from a
/// program, for an event with `attr`, `max_contexts` and `reads` bytes of counts
/// (`perf_prepare_sample`). `None` for more than a record can have. The dump of the
/// user's stack does not count, since it is cut to what is left.
pub(in crate::perf_event) fn record_bytes(
    attr: &PerfEventAttr,
    context: &SampledContext<'_>,
    max_contexts: usize,
    reads: usize,
    raw: usize,
) -> Option<usize> {
    let asked = |what: u64| attr.sample_type & what != 0;
    // How many entries or bytes follow, or the ABI of the registers.
    let heads = PERF_SAMPLE_CALLCHAIN
        | PERF_SAMPLE_BRANCH_STACK
        | PERF_SAMPLE_REGS_USER
        | PERF_SAMPLE_STACK_USER
        | PERF_SAMPLE_REGS_INTR
        | PERF_SAMPLE_AUX;
    let mut words = (attr.sample_type & heads).count_ones() as usize;
    if asked(PERF_SAMPLE_CALLCHAIN) {
        let parts = context.callchain(attr, max_contexts);
        for (_, addresses) in parts.into_iter().flatten() {
            words += 1 + addresses.len();
        }
    }
    if asked(PERF_SAMPLE_REGS_USER) && context.regs_user().is_some() {
        words += attr.sample_regs_user.count_ones() as usize;
    }
    if asked(PERF_SAMPLE_REGS_INTR) && context.regs_intr(attr).is_some() {
        words += attr.sample_regs_intr.count_ones() as usize;
    }
    let mut bytes = 8 * words + reads;
    if asked(PERF_SAMPLE_RAW) {
        bytes += perf_raw_bytes(raw.max(1));
    }
    perf_sample_record_bytes(attr.sample_type, bytes)
}

impl Staged<'_> {
    /// [`record_bytes`] of the record that `event` gets of this, with `raw` bytes in
    /// place of its own.
    fn record_bytes(&self, event: &PerfEventFile, raw: usize) -> Option<usize> {
        let context = SampledContext::of_share(self.ip, self.share);
        let reads = if event.attr.sample_type & PERF_SAMPLE_READ == 0 {
            0
        } else if self.reads.is_empty() {
            // The reader reads them. How many events it finds is a guess when
            // the group changes just now.
            let leader = event.leader_event().unwrap_or(event);
            let siblings = leader
                .group_members
                .try_lock()
                .map_or(0, |members| members.len());
            perf_event_read_size(event.attr.read_format, siblings)
        } else {
            8 * self.reads.len()
        };
        record_bytes(
            &event.attr,
            &context,
            event.max_chain_contexts(),
            reads,
            raw,
        )
    }
}

impl Outputs {
    /// Put `staged` in the ring, with `raw`. `false` when there is no room. For
    /// the one that [`Self::writing`] belongs to.
    fn write(&self, staged: &Staged<'_>, raw: &mut Raw<'_>) -> bool {
        let ring = self.ring.load(Ordering::Acquire);
        if ring.is_null() {
            return false;
        }
        let size = raw.size();
        let (words, _) = staged.measure(size);
        let head = self.head.load(Ordering::Relaxed);
        let used = head.wrapping_sub(self.tail.load(Ordering::Acquire)) as usize;
        let at = head as usize % WORDS;
        // As in `Staged::write`.
        let gap = if at + words > WORDS { WORDS - at } else { 0 };
        if used + gap + words > WORDS {
            return false;
        }
        // SAFETY: the reader keeps to what is between `tail` and `head`, and
        // nobody else writes. The words written are `words` from `at`, or from
        // the start if they do not fit there; the last of them are for `raw`.
        unsafe {
            let mut to = Writer(ring.add(at));
            if gap != 0 {
                to.words(&[WRAP]);
                to = Writer(ring);
            }
            staged.put(&mut to, size);
            if size != 0 {
                to.0.add(size.div_ceil(8) - 1).write(0);
                raw.copy_to(core::slice::from_raw_parts_mut(to.0.cast::<u8>(), size));
            }
        }
        self.head
            .store(head.wrapping_add((gap + words) as u64), Ordering::SeqCst);
        true
    }

    fn is_empty(&self) -> bool {
        self.head.load(Ordering::SeqCst) == self.tail.load(Ordering::Relaxed)
    }
}

/// Whether a CPU has outputs that nobody took.
pub(super) fn pending() -> bool {
    OUTPUTS
        .iter()
        .take(narf_lib::smp::cpu_id_bound())
        .flatten()
        .any(|outputs| !outputs.is_empty())
}

/// How far the rings of `cpu` are written.
pub(super) fn heads(cpu: usize) -> [u64; 2] {
    OUTPUTS.get(cpu).map_or([0; 2], |pair| {
        (pair.each_ref()).map(|outputs| outputs.head.load(Ordering::SeqCst))
    })
}

/// Whether the rings of `cpu` are read up to `heads`.
pub(super) fn are_read(cpu: usize, heads: &[u64; 2]) -> bool {
    OUTPUTS.get(cpu).is_none_or(|pair| {
        pair.iter()
            .zip(heads)
            .all(|(outputs, &head)| is_read(&outputs.tail, head))
    })
}

/// [`super::drain_cpu`] for the outputs of `cpu`.
pub(super) fn drain_cpu(cpu: usize, files: &mut Files) -> bool {
    let Some(pair) = OUTPUTS.get(cpu) else {
        return false;
    };
    let mut notify = false;
    for outputs in pair {
        if outputs.is_empty() {
            continue;
        }
        if outputs.reading.swap(true, Ordering::AcqRel) {
            // Whoever is at it leaves what came since it began, which the reader
            // is to look for then.
            without_interrupts(|| announce_to_reader(current_cpu()));
            continue;
        }
        // What comes meanwhile, by what this does too, waits for the next time.
        let head = outputs.head.load(Ordering::SeqCst);
        notify |= outputs.take(cpu, head, files);
        outputs.reading.store(false, Ordering::Release);
    }
    notify
}

impl Outputs {
    /// Hand on what is in the ring up to `head`. For the one that
    /// [`Self::reading`] belongs to.
    fn take(&self, cpu: usize, head: u64, files: &mut Files) -> bool {
        let ring = self.ring.load(Ordering::Acquire);
        let mut notify = false;
        let mut tail = self.tail.load(Ordering::Relaxed);
        while tail != head {
            let at = tail as usize % WORDS;
            // SAFETY: something was written, so there is a ring, and the writer
            // is done with all up to `head`.
            let words = unsafe { ring.add(at).read() } as usize;
            if words as u64 == WRAP {
                tail = tail.wrapping_add((WORDS - at) as u64);
            } else {
                // SAFETY: as above, for the `words` of the sample, which is in
                // one piece. The writer leaves them alone until `tail` is past
                // them.
                let sample = unsafe { core::slice::from_raw_parts(ring.add(at), words) };
                notify |= deliver(cpu, sample, files);
                tail = tail.wrapping_add(words as u64);
            }
            self.tail.store(tail, Ordering::Release);
        }
        notify
    }
}
