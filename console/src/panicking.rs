// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: kernel/panic.c (vpanic, panic_timeout,
// panic_on_oops), arch/x86/kernel/dumpstack.c (oops_end),
// arch/arm64/kernel/traps.c (die).

//! The end of the kernel: Linux's `panic()`.
//!
//! A Rust panic ([`panic_sink`]) and a fatal CPU exception
//! ([`fatal_exception`]) both end here. The first CPU to come in owns the
//! panic; another one that panics meanwhile halts. The owner masks its
//! interrupts, stops every other CPU, writes the report into a static buffer
//! and then takes [`STEPS`] in order: the report goes to the serial port and
//! the screen, into the kernel log store and out to the log savers, and the
//! machine restarts if `panic=` asks for it.
//!
//! Nothing here allocates or waits for a lock, except the persist hook. That
//! one goes through a filesystem and a disk driver, allocates from memory set
//! aside for it (`narf_memory::panic_reserve`), and comes after every other
//! saver. A step may still fault or panic, since the kernel is broken by now.
//! That comes back in through the same two functions, on the same CPU, and goes
//! on with the step after the one that failed. A step that wants a lock of a
//! stopped CPU is given up the same way ([`give_up_step`]). Each step runs at
//! most once, so this ends.

use core::cell::UnsafeCell;
use core::fmt::{self, Write as _};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::panic_cpu;

use crate::kmsg_dump::{kmsg_dump, KmsgDumpReason};
use crate::{klog, panic_fb_emit, panic_uart_emit, sys_info, PriorityWriter, TrapWriter};

/// Whether some CPU is panicking.
pub fn panicking() -> bool {
    panic_cpu::in_progress()
}

/// Whether the calling CPU is the one that panics.
pub fn panicking_here() -> bool {
    panic_cpu::on_this_cpu()
}

// ── The report ──────────────────────────────────────────────────────

/// Room for the whole report. Longer ones are cut.
const REPORT_BYTES: usize = 4096;

struct Report {
    text: [u8; REPORT_BYTES],
    len: usize,
    /// Where the panic message lies in `text`.
    message: (usize, usize),
}

struct ReportCell(UnsafeCell<Report>);

// SAFETY: only the CPU that owns the panic touches the cell (`ReportWriter`,
// `report`, `panic_message`), and no reference into it is held across code
// that can write it.
unsafe impl Sync for ReportCell {}

/// Static, because the panic may come from a stack that is nearly used up.
static REPORT: ReportCell = ReportCell(UnsafeCell::new(Report {
    text: [0; REPORT_BYTES],
    len: 0,
    message: (0, 0),
}));

/// Appends to [`REPORT`]. Only for the CPU that owns the panic.
struct ReportWriter;

impl ReportWriter {
    fn len(&self) -> usize {
        // SAFETY: the caller owns the panic; see `ReportCell`.
        unsafe { (*REPORT.0.get()).len }
    }
}

impl fmt::Write for ReportWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // SAFETY: the caller owns the panic, and the borrow ends with this
        // call, which runs no foreign code.
        let r = unsafe { &mut *REPORT.0.get() };
        let mut n = s.len().min(REPORT_BYTES - r.len);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        r.text[r.len..r.len + n].copy_from_slice(&s.as_bytes()[..n]);
        r.len += n;
        if n == s.len() {
            Ok(())
        } else {
            // Full. A later, shorter piece must not follow the cut one.
            Err(fmt::Error)
        }
    }
}

/// The report as far as it got. Only for the CPU that owns the panic, once it
/// has finished writing the report.
fn report() -> &'static str {
    // SAFETY: nothing writes the report any more; see `ReportCell`.
    let r = unsafe { &*REPORT.0.get() };
    core::str::from_utf8(&r.text[..r.len]).unwrap_or("")
}

/// The panic message inside [`report`].
fn panic_message() -> &'static str {
    // SAFETY: as in `report`.
    let (start, end) = unsafe { (*REPORT.0.get()).message };
    report().get(start..end).unwrap_or("")
}

/// `pr_emerg("Kernel panic - not syncing: %s\n", buf)`, keeping the message
/// for the last line.
fn write_message(w: &mut ReportWriter, message: fmt::Arguments<'_>) -> fmt::Result {
    w.write_str("Kernel panic - not syncing: ")?;
    let start = w.len();
    let written = w.write_fmt(message);
    let end = w.len();
    // SAFETY: the caller owns the panic; see `ReportCell`.
    unsafe { (*REPORT.0.get()).message = (start, end) };
    written?;
    w.write_str("\n")
}

fn write_panic_report(w: &mut ReportWriter, info: &PanicInfo<'_>) -> fmt::Result {
    writeln!(w, "\n*** KERNEL PANIC ***")?;
    write_message(w, format_args!("{}", info.message()))?;
    writeln!(w, "{info}")?;
    // The KASLR offset, so the slid addresses below can be symbolised
    // (`cargo narf build kallsyms --print-slide`). Linux prints it from its
    // panic notifier and nowhere else; the boot log deliberately does not
    // carry it. Early in the report so the fixed-size buffer cannot cut it
    // off.
    writeln!(w, "{}", narf_memory::kaslr::KernelOffset::current())?;
    #[cfg(target_arch = "x86_64")]
    write_backtrace(w)?;
    Ok(())
}

/// Whether a frame at `next` belongs to the stack of the one at `rbp`. A chain
/// leads from the CPU's stack for received frames to the one of the task that
/// sent them, which can lie below it.
#[cfg(target_arch = "x86_64")]
fn same_stack(rbp: u64, next: u64) -> bool {
    let next = narf_memory::kstack::stack_containing(next);
    next.is_none() || next == narf_memory::kstack::stack_containing(rbp)
}

/// Best-effort RBP-chain walk. The kernel is built with frame pointers;
/// each frame is `[saved_rbp, return_addr]`. Stops at null / unaligned /
/// outside the kernel half, to avoid a fault during panic.
#[cfg(target_arch = "x86_64")]
fn write_backtrace(w: &mut ReportWriter) -> fmt::Result {
    writeln!(w, "  backtrace (return addresses):")?;
    let mut rbp: u64;
    let mut rsp: u64;
    // SAFETY: reading rbp and rsp is always legal at CPL=0.
    unsafe {
        core::arch::asm!("mov {}, rbp", out(reg) rbp, options(nostack, preserves_flags));
        core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nostack, preserves_flags));
    }
    writeln!(w, "    rbp={rbp:#x} rsp={rsp:#x}")?;
    for depth in 0..32 {
        // Require a kernel HIGH-HALF rbp before dereferencing it.
        //
        // This also accepted low-half values, for "pre-Wave-2 stack swap"
        // frames. That allowance is both obsolete and actively harmful:
        //
        //   * obsolete, because `boot.S` switches rsp to the slid high-half
        //     alias (`add rsp, KERNEL_VIRT_BASE + slide`) BEFORE it calls
        //     `_start_rust`, so no Rust frame ever runs on a low stack; and
        //   * harmful, because `init_mmu` unmaps the low identity window
        //     apart from the AP trampoline. A stale low value that happens
        //     to be 8-aligned and outside the canonical hole — 0x400040, say
        //     — then passes every check here and faults when read, and cuts
        //     the report off.
        //
        // The stack scan below starts from rsp and is unaffected, so a panic
        // that reaches here with an unusable rbp still gets a backtrace.
        if rbp == 0 || rbp & 0x7 != 0 || rbp < 0xffff_8000_0000_0000 {
            break;
        }
        // SAFETY: rbp validated above; [rbp + 8] is the return address of the
        // current frame, [rbp] is the saved rbp.
        let (next_rbp, ret_addr): (u64, u64) = unsafe {
            let frame = rbp as *const u64;
            (frame.read_volatile(), frame.add(1).read_volatile())
        };
        writeln!(w, "    #{depth} {ret_addr:#018x}")?;
        if next_rbp <= rbp && same_stack(rbp, next_rbp) {
            // Walk only goes deeper; loop detection.
            break;
        }
        rbp = next_rbp;
    }
    // Stack-scan fallback for a chain that ends early (assembly, a frame that
    // was overwritten): also scan the stack from rsp for words that land in the
    // kernel .text — approximate return addresses to symbolize with addr2line
    // (`+off` from __text_start). Same technique as the trap handler.
    extern "C" {
        static __text_start: u8;
        static __text_end: u8;
    }
    let tstart = core::ptr::addr_of!(__text_start) as u64;
    let tend = core::ptr::addr_of!(__text_end) as u64;
    // Nothing is mapped above a kernel stack.
    let stack_end = narf_memory::kstack::stack_containing(rsp).map_or(u64::MAX, |(_, top)| top);
    if tend > tstart && rsp != 0 && rsp & 0x7 == 0 {
        writeln!(
            w,
            "  backtrace (stack words in kernel .text [{tstart:#x}..{tend:#x}], +off = addr2line):"
        )?;
        let mut printed = 0u32;
        for i in 0..256u64 {
            if printed >= 24 || rsp + i * 8 > stack_end - 8 {
                break;
            }
            // SAFETY: rsp is the live (aligned) kernel stack pointer; the
            // window stays on the current stack. Fatal path — best effort.
            let v = unsafe { core::ptr::read_volatile((rsp + i * 8) as *const u64) };
            if v >= tstart && v < tend {
                writeln!(w, "    [{:#06x}] {v:#018x}  (+{:#x})", i * 8, v - tstart)?;
                printed += 1;
            }
        }
    }
    Ok(())
}

// ── The way in ──────────────────────────────────────────────────────

/// Take the panic for this CPU (`panic_try_start`). `true` the first time;
/// `false` when the panic path itself failed on the CPU that owns it. Does
/// not return on a CPU that finds another one panicking.
fn enter() -> bool {
    // SAFETY: the panic path never returns to code that wants interrupts, and
    // it waits for none.
    unsafe { narf_arch::disable_interrupts() };
    if panic_cpu::try_start() {
        panic_cpu::set_lost_lock_hook(give_up_step);
        klog::enter_panic(false);
        klog::console_verbose();
        true
    } else if panic_cpu::on_this_cpu() {
        klog::enter_panic(ALONE.load(Ordering::Acquire));
        false
    } else {
        panic_cpu::self_stop()
    }
}

/// The step under way spins on a lock whose holder has stopped. Go on with the
/// next step instead: nobody returns to this one.
fn give_up_step() {
    klog::enter_panic(ALONE.load(Ordering::Acquire));
    note_failed_step(format_args!("a stopped CPU holds the lock it wants"));
    run_steps()
}

/// The panic handler's body. `info` is formatted into the static report, so
/// neither the heap nor much stack is needed.
pub fn panic_sink(info: &PanicInfo<'_>) -> ! {
    // A Rust panic ends the same way a fatal exception does: the
    // hypervisor exit device is told (after the restart step), so a
    // test VM does not hang on one path and exit on the other.
    EXIT_CODE
        .compare_exchange(0, FATAL_EXIT_CODE, Ordering::AcqRel, Ordering::Acquire)
        .ok();
    if enter() {
        stop_other_cpus();
        latch_status_panel(info);
        let _ = write_panic_report(&mut ReportWriter, info);
    } else {
        note_failed_step(format_args!("{info}"));
    }
    run_steps()
}

/// The end of a fatal CPU exception, after its handler printed the registers:
/// `oops_end` (x86) and `die` (arm64). Linux kills the task that was running
/// and goes on, unless an interrupt was, or `panic_on_oops` is set. Here the
/// stopped kernel code may hold any lock and nothing can undo what it did, so
/// it is always a panic, with Linux's `message` for it.
///
/// A hypervisor's exit device gets `exit_code` once the log is saved, which is
/// how the kernel tests see that the kernel died.
pub fn fatal_exception(message: fmt::Arguments<'_>, exit_code: u32) -> ! {
    EXIT_CODE.store(exit_code, Ordering::Release);
    if enter() {
        IS_OOPS.store(true, Ordering::Release);
        stop_other_cpus();
        let _ = write_message(&mut ReportWriter, message);
    } else {
        note_failed_step(message);
    }
    run_steps()
}

/// The CPUs that print a fatal exception's report.
static FATAL_REPORT: AtomicCpuMask = AtomicCpuMask::new();

/// A fatal exception's handler starts to print its report on this CPU, which
/// [`fatal_exception`] ends (`oops_begin`). Trap text goes to the screen too
/// from here on, whatever the console's loglevel.
pub fn begin_fatal_report() {
    FATAL_REPORT.set(narf_lib::percpu::current_cpu(), Ordering::AcqRel);
    klog::console_verbose();
}

/// Whether trap text on this CPU is a fatal exception's report.
pub(crate) fn in_fatal_report() -> bool {
    FATAL_REPORT.contains(narf_lib::percpu::current_cpu(), Ordering::Acquire)
}

/// Whether the calling CPU is dying, and may only try a lock, not wait for it:
/// the holder may be stopped, or be the code it interrupted.
pub fn may_not_wait() -> bool {
    panicking_here() || in_fatal_report()
}

/// Say that the panic path itself failed. Its own failure is not reported.
fn note_failed_step(what: fmt::Arguments<'_>) {
    static NOTING: AtomicBool = AtomicBool::new(false);
    if NOTING.swap(true, Ordering::AcqRel) {
        return;
    }
    let step = match NEXT_STEP.load(Ordering::Acquire).checked_sub(1) {
        Some(at) => STEPS.get(at).map_or("end", |step| step.0),
        None => "report",
    };
    let _ = writeln!(
        PriorityWriter::<0>,
        "\npanic: step \"{step}\" failed, going on with the next: {what}"
    );
    NOTING.store(false, Ordering::Release);
}

/// Latch the panic location into the shared diag state, so the framebuffer
/// status panel turns red and shows a compact marker (file and line hashed
/// into a u64). First-only semantics inside `latch_panic` keep the panic that
/// caused us even if a step panics again. Atomic-only — no allocation, no lock
/// acquisition.
fn latch_status_panel(info: &PanicInfo<'_>) {
    let mut marker: u64 = 0;
    if let Some(loc) = info.location() {
        // Cheap FNV-1a 64 of file path + line. Compact enough for the panel;
        // the operator can grep the kernel for the matching file/line later.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in loc.file().as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
        h ^= loc.line() as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
        marker = h;
    }
    narf_memory::diag::latch_panic(marker);
}

// ── Stopping the other CPUs ─────────────────────────────────────────

/// Panic-time "stop the other CPUs" callback (`smp_send_stop`), installed by
/// the interrupt layer that can interrupt them. Returns the (targeted,
/// stopped) CPU sets. Must be lock-free and bounded.
pub type PanicStopHook = fn() -> (CpuMask, CpuMask);

/// Stored as `PanicStopHook as usize`; 0 = none.
static PANIC_STOP_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Every other CPU has stopped.
static ALONE: AtomicBool = AtomicBool::new(false);

/// Install the panic-time CPU stop hook (a later call replaces it).
pub fn set_panic_stop_hook(hook: PanicStopHook) {
    PANIC_STOP_HOOK.store(hook as usize, Ordering::Release);
}

/// `panic_other_cpus_shutdown`: from here on no other CPU runs a task, so none
/// keeps issuing filesystem or disk I/O against state this panic has declared
/// inconsistent, and what they were holding stays as it is.
fn stop_other_cpus() {
    let online = || narf_lib::smp::online_bitmap().without(narf_lib::percpu::current_cpu());
    let h = PANIC_STOP_HOOK.swap(0, Ordering::AcqRel);
    if h == 0 {
        panic_cpu::begin_stop();
        ALONE.store(online().is_empty(), Ordering::Release);
        klog::enter_panic(ALONE.load(Ordering::Acquire));
        return;
    }
    // SAFETY: stored as `PanicStopHook as usize` in `set_panic_stop_hook`.
    let f: PanicStopHook = unsafe { core::mem::transmute(h) };
    let (targeted, stopped) = f();
    let running = online()
        .and_not(&stopped)
        .and_not(&panic_cpu::self_stopped());
    ALONE.store(running.is_empty(), Ordering::Release);
    klog::enter_panic(running.is_empty());
    if !running.is_empty() {
        let _ = writeln!(
            TrapWriter,
            "panic: CPUs {} did not stop (targeted {})",
            running.list(),
            targeted.list()
        );
    }
}

// ── The steps ───────────────────────────────────────────────────────

/// What a panic does once the report is written, in `vpanic`'s order, each step
/// with the name it has when it fails. The report comes before the first step
/// that may stall in firmware, and the saver that drives a disk by itself is
/// the last one.
static STEPS: [(&str, fn()); 12] = [
    ("serial port", || panic_uart_emit(report().as_bytes())),
    ("screen", || panic_fb_emit(report().as_bytes())),
    ("oops dump", dump_oops),
    ("kernel log", log_report),
    ("notifiers", run_panic_notifiers),
    ("sys_info", || sys_info::sys_info(panic_print())),
    ("panic dump", || kmsg_dump(KmsgDumpReason::Panic)),
    ("console replay", replay_console),
    ("boot log", || {
        run_persist_hook(PersistFlush::Panic(unlogged_report()));
    }),
    // `panic=` restart first: the hypervisor exit must never pre-empt
    // a requested restart (it ended every CPU of a CI guest before
    // the restart could run). The exit is the last resort, after the
    // end line, for a kernel that is staying dead.
    ("restart", restart),
    ("end line", print_end_line),
    ("hypervisor", leave_hypervisor),
];

/// Index into [`STEPS`] of the step to take next, advanced before it runs.
static NEXT_STEP: AtomicUsize = AtomicUsize::new(0);

/// Take the steps that `next` has not passed yet. A step that fails comes back
/// in here and takes the rest.
fn take_steps(steps: &[(&str, fn())], next: &AtomicUsize) {
    while let Some((_, step)) = steps.get(next.fetch_add(1, Ordering::AcqRel)) {
        step();
    }
}

fn run_steps() -> ! {
    take_steps(&STEPS, &NEXT_STEP);
    narf_arch::halt_forever();
}

/// The panic is the end of a fatal CPU exception.
static IS_OOPS: AtomicBool = AtomicBool::new(false);

/// `oops_exit`'s `kmsg_dump(KMSG_DUMP_OOPS)`: before the panic's own lines
/// enter the log. The exception's report is there already.
fn dump_oops() {
    if IS_OOPS.load(Ordering::Acquire) {
        kmsg_dump(KmsgDumpReason::Oops);
    }
}

/// The report is in the kernel log store.
static LOGGED: AtomicBool = AtomicBool::new(false);

fn log_report() {
    let text = report();
    // A cut report has no last line end, and only whole lines can be read.
    let end = if text.ends_with('\n') { "" } else { "\n" };
    LOGGED.store(
        klog::record_panic(text) && (end.is_empty() || klog::record_panic(end)),
        Ordering::Release,
    );
}

/// The report, for a saver that reads the log store and would miss it there.
fn unlogged_report() -> &'static str {
    if LOGGED.load(Ordering::Acquire) {
        ""
    } else {
        report()
    }
}

/// `console_flush_on_panic(CONSOLE_REPLAY_ALL)`: the whole kernel log once
/// more, on the serial port and the screen, for `panic_console_replay` or its
/// bit in `panic_print`.
fn replay_console() {
    if !panic_console_replay() && panic_print() & sys_info::CONSOLE_REPLAY == 0 {
        return;
    }
    // One record with its time. Longer ones, of many lines, are cut.
    let mut text = [0u8; 1152];
    let mut seq = 0;
    while let Some((next, len)) = klog::replay_record(seq, &mut text) {
        panic_uart_emit(&text[..len]);
        panic_fb_emit(&text[..len]);
        seq = next;
    }
}

/// Told that the kernel died: Linux's `panic_notifier_list`. Runs on the
/// dying CPU with the others stopped, so it must neither wait for a lock nor
/// allocate. The machine may be gone once it returns.
pub type PanicNotifier = fn();

/// Each stored as `PanicNotifier as usize`; 0 = free.
static PANIC_NOTIFIERS: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];

/// Add a panic notifier; adding one again changes nothing. `false` when the
/// table is full.
pub fn register_panic_notifier(notifier: PanicNotifier) -> bool {
    let new = notifier as usize;
    PANIC_NOTIFIERS.iter().any(|slot| {
        match slot.compare_exchange(0, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => true,
            Err(taken) => taken == new,
        }
    })
}

/// Run the panic notifiers, each once.
fn run_panic_notifiers() {
    for slot in &PANIC_NOTIFIERS {
        let f = slot.swap(0, Ordering::AcqRel);
        if f != 0 {
            // SAFETY: only `register_panic_notifier` stores non-zero values,
            // each a `PanicNotifier as usize`.
            let f: PanicNotifier = unsafe { core::mem::transmute(f) };
            f();
        }
    }
}

/// Why the persistent log is flushed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PersistFlush<'a> {
    /// The kernel panicked. The kernel log store ends with the report, unless
    /// it could not take it: then this is the report.
    Panic(&'a str),
    /// A deliberate reboot or power-off is next.
    Transition,
}

/// Persistent-log flush callback. The hook must bound its own work and must
/// never block on a lock: on the panic path any other CPU may have died
/// holding it.
pub type PersistHook = fn(PersistFlush<'_>);

/// Stored as `PersistHook as usize`; 0 = none.
static PERSIST_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the persistent-log flush hook (one sink; a later call replaces it).
pub fn set_persist_hook(hook: PersistHook) {
    PERSIST_HOOK.store(hook as usize, Ordering::Release);
}

/// Run the persistent-log flush hook, if installed. Lock-free.
pub fn run_persist_hook(why: PersistFlush<'_>) {
    let h = PERSIST_HOOK.swap(0, Ordering::AcqRel);
    if h != 0 {
        // SAFETY: stored as `PersistHook as usize` in `set_persist_hook`.
        let f: PersistHook = unsafe { core::mem::transmute(h) };
        f(why);
        // A reboot hook that returns may run again on a later transition.
        if why == PersistFlush::Transition {
            PERSIST_HOOK.store(h, Ordering::Release);
        }
    }
}

/// What the hypervisor's exit device is told; 0 = nothing.
static EXIT_CODE: AtomicU32 = AtomicU32::new(0);

/// The exit code a fatal exception and a Rust panic both report.
pub const FATAL_EXIT_CODE: u32 = 42;

/// Whether the hypervisor exit may run: only when no `panic=`
/// restart is pending. A restart that was requested but could not
/// run still ends here, so a dead guest does not hang forever.
fn hypervisor_exit_allowed(timeout: i32) -> bool {
    timeout == 0
}

fn leave_hypervisor() {
    let code = EXIT_CODE.load(Ordering::Acquire);
    if code == 0 {
        return;
    }
    if !hypervisor_exit_allowed(panic_timeout()) {
        // The restart step already ran (or is counting down in its
        // hook); ending the VM here would defeat `panic=`.
        let _ = writeln!(
            PriorityWriter::<0>,
            "panic: hypervisor exit suppressed: panic={} restart takes precedence",
            panic_timeout()
        );
        return;
    }
    let _ = writeln!(
        PriorityWriter::<0>,
        "panic: source=hypervisor-exit code={code}: telling the exit device the kernel died"
    );
    // SAFETY: the kernel is dead, no restart is pending, and
    // `signal_exit` itself is gated to a QEMU/KVM guest; without the
    // device nothing happens.
    unsafe { narf_arch::signal_exit(code) };
}

// ── panic= and the restart ──────────────────────────────────────────

/// `panic_timeout` (`panic=`, `kernel.panic`).
static PANIC_TIMEOUT: AtomicI32 = AtomicI32::new(0);

/// `panic_on_oops` (`oops=panic`, `kernel.panic_on_oops`). Kept and shown
/// only: see [`fatal_exception`].
static PANIC_ON_OOPS: AtomicI32 = AtomicI32::new(0);

/// `kernel.panic`: seconds from a panic to the restart. Negative restarts at
/// once, 0 never does.
pub fn panic_timeout() -> i32 {
    PANIC_TIMEOUT.load(Ordering::Acquire)
}

pub fn set_panic_timeout(seconds: i32) {
    PANIC_TIMEOUT.store(seconds, Ordering::Release);
}

/// `kernel.panic_on_oops`.
pub fn panic_on_oops() -> i32 {
    PANIC_ON_OOPS.load(Ordering::Acquire)
}

pub fn set_panic_on_oops(on: i32) {
    PANIC_ON_OOPS.store(on, Ordering::Release);
}

/// `panic_print` (`panic_print=`, `panic_sys_info=` and their sysctls): what
/// [`sys_info`] prints in a panic.
static PANIC_PRINT: AtomicU64 = AtomicU64::new(0);

/// `panic_console_replay`
static PANIC_CONSOLE_REPLAY: AtomicBool = AtomicBool::new(false);

/// `kernel.panic_print`, and as names `kernel.panic_sys_info`.
pub fn panic_print() -> u64 {
    PANIC_PRINT.load(Ordering::Acquire)
}

pub fn set_panic_print(mask: u64) {
    PANIC_PRINT.store(mask, Ordering::Release);
}

/// `panic_print_deprecated`. Linux warns whoever sets `panic_print` by number.
pub fn note_panic_print_deprecated() {
    static NOTED: AtomicBool = AtomicBool::new(false);
    if !NOTED.swap(true, Ordering::Relaxed) {
        let _ = PriorityWriter::<6>.write_str(
            "Kernel: The 'panic_print' parameter is now deprecated. \
             Please use 'panic_sys_info' and 'panic_console_replay' instead.\n",
        );
    }
}

pub fn panic_console_replay() -> bool {
    PANIC_CONSOLE_REPLAY.load(Ordering::Acquire)
}

pub fn set_panic_console_replay(on: bool) {
    PANIC_CONSOLE_REPLAY.store(on, Ordering::Release);
}

/// What the kernel command line says about panics.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PanicParams {
    pub timeout: Option<i32>,
    pub on_oops: Option<i32>,
    pub print: Option<u64>,
    /// `print` came by number, from `panic_print`.
    pub print_deprecated: bool,
    pub console_replay: Option<bool>,
    /// `kernel.kernel_sys_info`
    pub sys_info: Option<u64>,
}

impl PanicParams {
    /// Read the panic parameters and their sysctls from the command line's
    /// words. The last of several wins, a value that is no number is ignored,
    /// and a `sysctl.` parameter beats the others: Linux applies those last
    /// (`do_sysctl_args`).
    pub fn parse<'a>(words: impl Iterator<Item = &'a str>) -> Self {
        let mut early = Self::default();
        let mut sysctl = Self::default();
        // The words after `--` are init's.
        for word in words.take_while(|w| *w != "--") {
            let (key, value) = match word.split_once('=') {
                Some((key, value)) => (key, value),
                // A bare switch is on.
                None => (word, "1"),
            };
            let bare = !word.contains('=');
            match key {
                "panic" if !bare => early.timeout = parse_int(value).or(early.timeout),
                "oops" if value == "panic" => early.on_oops = Some(1),
                _ if is_param(key, "panic_print") && !bare => {
                    early.print = parse_ulong(value).or(early.print);
                    early.print_deprecated = true;
                }
                _ if is_param(key, "panic_sys_info") && !bare => {
                    early.print = Some(sys_info::parse_sys_info(value));
                }
                _ if is_param(key, "panic_console_replay") => {
                    early.console_replay = parse_bool(value).or(early.console_replay);
                }
                _ if bare => {}
                _ if is_sysctl(key, "kernel.panic") => {
                    sysctl.timeout = parse_int(value).or(sysctl.timeout);
                }
                _ if is_sysctl(key, "kernel.panic_on_oops") => {
                    sysctl.on_oops = parse_int(value).or(sysctl.on_oops);
                }
                _ if is_sysctl(key, "kernel.panic_print") => {
                    sysctl.print = parse_ulong(value).or(sysctl.print);
                    sysctl.print_deprecated = true;
                }
                _ if is_sysctl(key, "kernel.panic_sys_info") => {
                    sysctl.print = Some(sys_info::parse_sys_info(value));
                }
                _ if is_sysctl(key, "kernel.kernel_sys_info") => {
                    sysctl.sys_info = Some(sys_info::parse_sys_info(value));
                }
                _ => {}
            }
        }
        Self {
            timeout: sysctl.timeout.or(early.timeout),
            on_oops: sysctl.on_oops.or(early.on_oops),
            print: sysctl.print.or(early.print),
            print_deprecated: sysctl.print_deprecated || early.print_deprecated,
            console_replay: early.console_replay,
            sys_info: sysctl.sys_info,
        }
    }
}

/// `parameq`: `-` and `_` are the same in a parameter's name.
fn is_param(key: &str, name: &str) -> bool {
    let plain = |b: u8| if b == b'-' { b'_' } else { b };
    key.bytes().map(plain).eq(name.bytes())
}

/// Whether `key` is `sysctl.<name>`; Linux takes `/` for `.` too.
fn is_sysctl(key: &str, name: &str) -> bool {
    let dotted = |b: u8| if b == b'/' { b'.' } else { b };
    key.strip_prefix("sysctl.")
        .or_else(|| key.strip_prefix("sysctl/"))
        .is_some_and(|k| k.bytes().map(dotted).eq(name.bytes()))
}

/// The number in `s` as `kstrto*(s, 0, ..)` reads it: decimal, `0x` hex or
/// leading-`0` octal, with a sign.
fn parse_number(s: &str) -> Option<i128> {
    let (negative, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let (digits, radix) = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        (hex, 16)
    } else if digits.len() > 1 && digits.starts_with('0') {
        (&digits[1..], 8)
    } else {
        (digits, 10)
    };
    // `from_str_radix` would take a second sign.
    if !digits.starts_with(|c: char| c.is_digit(radix)) {
        return None;
    }
    let v = i128::from(u64::from_str_radix(digits, radix).ok()?);
    Some(if negative { -v } else { v })
}

/// `kstrtoint`
fn parse_int(s: &str) -> Option<i32> {
    i32::try_from(parse_number(s)?).ok()
}

/// `kstrtoul`, which takes no minus sign.
fn parse_ulong(s: &str) -> Option<u64> {
    if s.starts_with('-') {
        return None;
    }
    u64::try_from(parse_number(s)?).ok()
}

/// `kstrtobool`
fn parse_bool(s: &str) -> Option<bool> {
    match s.as_bytes() {
        [b'e' | b'E' | b'y' | b'Y' | b't' | b'T' | b'1', ..] | [b'o' | b'O', b'n' | b'N', ..] => {
            Some(true)
        }
        [b'd' | b'D' | b'n' | b'N' | b'f' | b'F' | b'0', ..] | [b'o' | b'O', b'f' | b'F', ..] => {
            Some(false)
        }
        _ => None,
    }
}

/// Apply the panic parameters of the kernel command line. Called once, as
/// early as the command line can be read.
pub fn panic_setup<'a>(words: impl Iterator<Item = &'a str>) {
    let params = PanicParams::parse(words);
    if let Some(seconds) = params.timeout {
        set_panic_timeout(seconds);
    }
    if let Some(on) = params.on_oops {
        set_panic_on_oops(on);
    }
    if let Some(mask) = params.print {
        set_panic_print(mask);
    }
    if params.print_deprecated {
        note_panic_print_deprecated();
    }
    if let Some(on) = params.console_replay {
        set_panic_console_replay(on);
    }
    if let Some(mask) = params.sys_info {
        sys_info::set_default_sys_info(mask);
    }
}

/// What follows a panic, from `panic_timeout`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PanicRestart {
    /// 0: the machine stays as it is, with the report on its screen.
    Never,
    /// Negative: restart at once.
    Now,
    /// Restart after so many seconds.
    After(u32),
}

/// Decide what [`panic_timeout`] asks for.
pub fn panic_restart(timeout: i32) -> PanicRestart {
    match timeout {
        0 => PanicRestart::Never,
        t if t < 0 => PanicRestart::Now,
        t => PanicRestart::After(t.unsigned_abs()),
    }
}

/// Wait so many seconds and restart the machine: `emergency_restart` with the
/// `reboot=panic_` mode. Runs with interrupts off and the other CPUs stopped.
/// May return when nothing restarts the machine.
pub type PanicRestartHook = fn(delay_secs: u32);

/// Stored as `PanicRestartHook as usize`; 0 = none.
static PANIC_RESTART_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the restart hook; the power crate owns the restart methods.
pub fn set_panic_restart_hook(hook: PanicRestartHook) {
    PANIC_RESTART_HOOK.store(hook as usize, Ordering::Release);
}

fn restart() {
    restart_for(panic_timeout());
}

fn restart_for(timeout: i32) {
    let delay = match panic_restart(timeout) {
        PanicRestart::Never => return,
        PanicRestart::Now => 0,
        PanicRestart::After(seconds) => {
            let _ = writeln!(PriorityWriter::<0>, "Rebooting in {seconds} seconds..");
            seconds
        }
    };
    let h = PANIC_RESTART_HOOK.load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: stored as `PanicRestartHook as usize` in
        // `set_panic_restart_hook`.
        let f: PanicRestartHook = unsafe { core::mem::transmute(h) };
        f(delay);
    }
}

/// Linux's last line when it does not restart.
fn print_end_line() {
    let _ = writeln!(
        PriorityWriter::<0>,
        "---[ end Kernel panic - not syncing: {} ]---",
        panic_message()
    );
}

#[path = "panicking_tests.rs"]
mod tests;
