// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86_64 trap frame + Rust-side dispatch.
//!
//! Each CPU exception/interrupt has an asm stub (`trap_entry.S`)
//! that pushes a (possibly synthetic) error code, the vector
//! number and all general-purpose registers, then saves the
//! interrupted domain rights and installs scoped trap rights
//! before any Rust runs — PKRS to FRAME + TCB plus every key the
//! interrupted context could access (denied keys stay denied,
//! `pks::pkrs_for_trap_entry`), or CR3 to the FRAME PCID clone
//! when a domain clone was live (a live user root is never
//! stripped) — calls `rust_trap_handler(&TrapFrame)`, restores
//! the exact saved rights, and returns via `iretq` (the handler
//! may rewrite the frame, e.g. the recoverable-probe path, or
//! not return at all on a fatal fault). Dispatch then narrows
//! each hard-IRQ handler to its declared domain scope
//! (FRAME + TCB + domain; undeclared = FRAME). This is not
//! confinement: FRAME + TCB stay reachable, and taking a trap
//! under FRAME-closed rights — CPU table reads and trap-frame
//! push included, on the TCB-tagged tables and domain-swapped
//! trap stacks — is constructed but unverified on PKS hardware
//! (`docs/BOUNDARY_DISCIPLINE.md`).

use core::fmt::Write;

use narf_console::TrapWriter;

/// Copy a kernel object into the active user address space under the x86
/// recoverable-uaccess probe. A range that is not all in the user half is
/// refused. A healable supervisor #PF first follows the ordinary demand-page,
/// stack-growth, or COW path and resumes the copy. An
/// unmapped/read-only/overflow target reaches the probe fixup and returns
/// `false`, so signal delivery can force the default action instead of
/// panicking the kernel. This single guarded access is also race-safe when a
/// CLONE_VM sibling changes the mapping while the frame is being written.
#[cfg(target_arch = "x86_64")]
unsafe fn signal_copy_to_user<T: Copy>(dst: u64, src: &T) -> bool {
    // SAFETY: the kernel is about to return to the task being signalled, from a
    // system call, an exception or an interrupt that is over: its address space
    // is active and no spinlock is held. `dst` may be any address.
    unsafe { narf_userspace::signal_frame::write(dst, src) }
}

/// [`signal_copy_to_user`] for a byte slice (the variable-size xstate area).
#[cfg(target_arch = "x86_64")]
unsafe fn signal_copy_bytes_to_user(dst: u64, src: &[u8]) -> bool {
    // SAFETY: as in `signal_copy_to_user`.
    unsafe { narf_userspace::signal_frame::write_bytes(dst, src) }
}

/// Stall watchdog: Linux's hung-task detector (`kernel/hung_task.c`) and
/// soft/hard-lockup detector (`kernel/watchdog.c`), NARF's stranded-wakeup
/// probes and the RCU CPU-stall warning, all driven from the timer tick.
///
/// Each detector reports only a stall, never an idle system: every task
/// parked in an interruptible wait and every CPU halted prints nothing.
///
/// * **Hung task** — a user task parked in an uninterruptible wait (a
///   synchronous kernel wait: filesystem I/O or a kernel lock; see
///   `narf_userspace::task::check_hung_tasks` for the mapping), or a kernel
///   task blocked in one (`narf_lib::hung_task`: an async mutex, a btrfs
///   transaction join or close), that has not been woken for
///   `hung_task_timeout_secs` (120 s):
///   `INFO: task <comm>:<pid> blocked for more than N seconds.`, at most
///   `hung_task_warnings` (10) times per boot. Checked every timeout, as
///   khungtaskd does.
/// * **Soft lockup** — an awake CPU that has passed no scheduling point for
///   `2 * watchdog_thresh` (20 s): `BUG: soft lockup - CPU#N stuck for Ns!`,
///   repeated every 20 s while it lasts.
/// * **Hard lockup** — an awake CPU that has taken no timer interrupt and
///   passed no scheduling point for `watchdog_thresh` (10 s):
///   `Watchdog detected hard LOCKUP on cpu N`, once per episode.
/// * **Executor lockup** — a halted CPU with work its idle commit would not
///   halt over (a pending wake, a dispatchable task) and no scheduling point
///   for 20 s: `BUG: executor lockup - CPU#N idle with runnable work for
///   Ns!`, Linux's workqueue lockup. A wake whose kick never reached it.
/// * **Runnable, not dispatched** — the task on a CPU that has been runnable
///   longest without running (ready queue, wake inbox, woken-parked set),
///   once it has waited `workqueue.watchdog_thresh` (10 s): `BUG: CPU#N:
///   task [comm:pid] runnable for Ns without running`, once per stall, with
///   the CPU's state and the dump. Linux's workqueue watchdog at task
///   granularity; it sees an awake CPU that has stopped serving a task,
///   which the run-delay report (written at dispatch) never can.
/// * **RCU stall** — a CPU holding a grace period open; one report.
/// * **Stranded wakeup** — a parked task whose own epoll or poll set is
///   ready, window after window: a lost wakeup, which no idle system shows.
/// * **Interrupt storm** — one vector at `IRQ_STORM_RATE` (100,000/s) or
///   more on one CPU for `IRQ_STORM_WINDOWS` (5) windows: `irq storm: CPU#N
///   vector V (handler) at R/s for W windows`, once per episode. Reported,
///   not masked; the dispatch layer's unhandled-IRQ detector ("irq N: nobody
///   cared") is what disables a vector.
///
/// A report carries one bounded state dump ([`dump`]): per-CPU state (an
/// NMI samples the RIP of every awake CPU with work) with each CPU's
/// hard-IRQ share over the last window (interrupts per second, hard-IRQ
/// time, soft-masked arrivals, busiest vectors), timer wheel, perf, and
/// the tasks that are NOT in a healthy interruptible park, at most
/// [`CENSUS_MAX`] of them. Every lockup line is followed by its CPU's
/// hard-IRQ share.
///
/// Boot parameters keep Linux's names: `watchdog_thresh=N` (0 or
/// `nowatchdog` disables both lockup detectors), `nosoftlockup`,
/// `softlockup_panic=N` (panic after N thresholds),
/// `nmi_watchdog=[panic,][0|1]`, their files under `/proc/sys/kernel`
/// (`narf_observability::watchdog::LockupKnob`) and the `sysctl.` form of those,
/// `hung_task_panic=1`, `sysctl.kernel.hung_task_timeout_secs=N` (0
/// disables), `sysctl.kernel.hung_task_warnings=N` (-1 unlimited),
/// `workqueue.watchdog_thresh=N` (0 disables) and `rcu_stall_panic`.
/// Nothing panics by default, as in Linux.
///
/// Off by default — build with `--features stall-watchdog`. Per tick it
/// costs a few relaxed stores; the checks run once per second on one CPU.
/// Size the stall watchdog for the CPUs discovery reported; see `stall_wd`.
#[cfg(feature = "stall-watchdog")]
pub fn stall_watchdog_init() {
    stall_wd::init();
}

#[cfg(feature = "stall-watchdog")]
mod stall_wd {
    use alloc::boxed::Box;
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicU8, Ordering};
    use narf_console::TrapWriter;
    use narf_lib::tcb_arena::TcbVec;
    use narf_observability::watchdog::{
        per_sec, permille, CpuSample, IrqShare, IrqStormWatch, Lockup, LockupSettings, LockupWatch,
        RunnableSample, RunnableWatch, IRQ_TOP_N, LOCKUP_CONFIG, RUNNABLE_THRESH_SECS,
    };

    const NVEC: usize = narf_interrupts::NUM_VECTORS;

    /// One CPU's watchdog state.
    struct CpuWd {
        // Last interrupted RIP / CPL / task / trap stage, recorded every tick.
        last_rip: AtomicU64,
        last_cpl: AtomicU8,
        last_task: AtomicU64,
        last_stage: AtomicU8,
        // NMI-sampled RIP/CS + a seq bumped on each sample. `last_rip` only
        // updates when the CPU takes a trap; a CPU wedged in an IF=0 spin
        // takes none, so its `last_rip` stays stale and hides the spin site.
        // The dump NMIs such a CPU (non-maskable → lands anyway) and the NMI
        // handler records its interrupted RIP here, revealing where it is
        // stuck. `nmi_mark` is the seq the dump saw before asking.
        nmi_rip: AtomicU64,
        nmi_cs: AtomicU64,
        nmi_seq: AtomicU64,
        nmi_mark: AtomicU64,
        /// Linux `watchdog_timer_fn` (kernel/watchdog.c): a pinned hard
        /// hrtimer on every CPU every `sample_period` (`watchdog_thresh * 2
        /// / 5`, 4 s), tickless idle or not. Its interrupt runs [`tick`], so
        /// the detectors keep running when every CPU idles, and every CPU
        /// takes an interrupt at least that often, as on Linux. Armed by the
        /// CPU's own first tick.
        timer: narf_scheduler::narf_time::hrtimer::HrTimer,
        // ── hard-IRQ share (see `irq_sample`) ──
        /// This CPU's count of each vector at the last window.
        irq_base: [AtomicU64; NVEC],
        irq_hard_base: AtomicU64,
        irq_masked_base: AtomicU64,
        /// The last window: interrupts per second, hard-IRQ time in tenths
        /// of a percent, soft-masked arrivals per second, and the busiest
        /// vectors with their rates.
        irq_rate: AtomicU64,
        irq_hard_pm: AtomicU64,
        irq_masked_rate: AtomicU64,
        irq_top: [AtomicU64; IRQ_TOP_N],
    }

    impl CpuWd {
        const fn new() -> Self {
            Self {
                last_rip: AtomicU64::new(0),
                last_cpl: AtomicU8::new(0),
                last_task: AtomicU64::new(0),
                last_stage: AtomicU8::new(0),
                nmi_rip: AtomicU64::new(0),
                nmi_cs: AtomicU64::new(0),
                nmi_seq: AtomicU64::new(0),
                nmi_mark: AtomicU64::new(0),
                timer: narf_scheduler::narf_time::hrtimer::HrTimer::new(
                    wd_timer_fn,
                    narf_scheduler::narf_time::hrtimer::ClockId::Monotonic,
                    narf_scheduler::narf_time::hrtimer::HrtimerMode::ABS_HARD,
                ),
                irq_base: [const { AtomicU64::new(0) }; NVEC],
                irq_hard_base: AtomicU64::new(0),
                irq_masked_base: AtomicU64::new(0),
                irq_rate: AtomicU64::new(0),
                irq_hard_pm: AtomicU64::new(0),
                irq_masked_rate: AtomicU64::new(0),
                irq_top: [const { AtomicU64::new(0) }; IRQ_TOP_N],
            }
        }
    }

    /// Every CPU's state and the detectors, sized at [`init`] for the CPUs
    /// the firmware reported (`cpu_id_bound`) and never freed: the hrtimers
    /// in it stay queued for the life of the system. About 2.3 KiB a CPU,
    /// most of it the per-vector baselines, so a static sized for
    /// `MAX_CPUS` would cost megabytes on a machine with a handful.
    struct State {
        cpus: TcbVec<CpuWd>,
        lockup: LockupWatch,
        runnable: RunnableWatch,
        storm: IrqStormWatch,
    }

    static STATE: AtomicPtr<State> = AtomicPtr::new(core::ptr::null_mut());

    fn state() -> Option<&'static State> {
        // SAFETY: published once by `init`, leaked, never freed or moved.
        unsafe { STATE.load(Ordering::Acquire).as_ref() }
    }

    fn cpu_wd(cpu: usize) -> Option<&'static CpuWd> {
        state()?.cpus.get(cpu)
    }

    /// Size the watchdog for the CPUs discovery reported. Called once on the
    /// boot CPU after the CPU count is known and before the APs start; ticks
    /// before it are not watched. A CPU numbered past that bound (none is
    /// brought up past it) is never watched.
    pub fn init() {
        if state().is_some() {
            return;
        }
        let n = narf_lib::smp::cpu_id_bound();
        let cpus: TcbVec<CpuWd> = (0..n).map(|_| CpuWd::new()).collect();
        let st = Box::new(State {
            cpus,
            lockup: LockupWatch::new(n),
            runnable: RunnableWatch::new(n),
            storm: IrqStormWatch::new(n),
        });
        LOCKUP_CONFIG.start(narf_boot::args().tokens());
        let _ = writeln!(TrapWriter, "STALL-WD: watching {n} CPU(s)");
        STATE.store(Box::into_raw(st), Ordering::Release);
    }

    /// Record the interrupted RIP/CS of the current CPU from an NMI trap frame.
    /// Called from the NMI dispatch (vector 2) so the stuck-CPU probe can read
    /// where a wedged CPU is spinning. Lock-free (NMI context).
    pub fn record_nmi(cpu: usize, rip: u64, cs: u64) {
        if let Some(c) = cpu_wd(cpu) {
            c.nmi_rip.store(rip, Ordering::Relaxed);
            c.nmi_cs.store(cs, Ordering::Relaxed);
            c.nmi_seq.fetch_add(1, Ordering::Release);
        }
    }
    /// `sample_period` in ns (0 until the first tick reads the parameters,
    /// and while the detectors are disabled).
    static SAMPLE_PERIOD_NS: AtomicU64 = AtomicU64::new(0);

    fn wd_timer_fn(
        t: &narf_scheduler::narf_time::hrtimer::HrTimer,
    ) -> narf_scheduler::narf_time::hrtimer::HrtimerRestart {
        use narf_scheduler::narf_time::hrtimer::HrtimerRestart;
        let period = SAMPLE_PERIOD_NS.load(Ordering::Relaxed);
        if period == 0 {
            return HrtimerRestart::NoRestart;
        }
        t.forward(narf_scheduler::narf_time::monotonic_ns(), period);
        HrtimerRestart::Restart
    }

    /// Arm this CPU's watchdog hrtimer if it is not queued (`watchdog_enable`).
    fn arm_wd_timer(c: &'static CpuWd, p: &LockupSettings) {
        let period = p.thresh_ns.saturating_mul(2) / 5;
        if SAMPLE_PERIOD_NS.load(Ordering::Relaxed) != period {
            SAMPLE_PERIOD_NS.store(period, Ordering::Relaxed);
        }
        if period == 0 || c.timer.is_queued() {
            return;
        }
        let first = narf_scheduler::narf_time::monotonic_ns().saturating_add(period);
        // SAFETY: the timer lives in the leaked `State`: it never moves and
        // is never freed.
        unsafe {
            narf_scheduler::narf_time::hrtimer::hrtimer_start_range_ns(
                &c.timer,
                first,
                0,
                narf_scheduler::narf_time::hrtimer::HrtimerMode::ABS_PINNED,
            )
        };
    }

    // Check cadence (whichever CPU ticks first in a window runs it).
    static LAST_CHECK_CYCLES: AtomicU64 = AtomicU64::new(0);
    /// Check windows run so far (~1 s each).
    static WINDOWS: AtomicU64 = AtomicU64::new(0);
    static RCU_REPORTED: AtomicBool = AtomicBool::new(false);
    /// Monotonic ns of the last hung-task scan (0 before the first).
    static HUNG_LAST_SCAN_NS: AtomicU64 = AtomicU64::new(0);
    /// `sysctl_hung_task_warnings`: reports left (set from [`params`]).
    static HUNG_WARNINGS: AtomicU64 = AtomicU64::new(0);
    /// Consecutive windows the same stranded set was seen.
    static STRAND_STREAK: AtomicU64 = AtomicU64::new(0);
    static STRANDED_DUMPED: AtomicBool = AtomicBool::new(false);
    /// Window number of the most recent strand report, so reports are
    /// SPACED rather than capped in total.
    ///
    /// A total cap is the same trap as a one-shot, just deferred: it is
    /// spent on whichever tasks wedge earliest in boot, and anything that
    /// wedges later never appears at all. That is exactly the case worth
    /// seeing — kwin_wayland deadlocks minutes in, after PLASMA-READY, long
    /// after a 12-report budget has been consumed by early-boot noise.
    /// Spacing keeps the log bounded (one report per
    /// `STRAND_REPORT_SPACING_WINDOWS` windows) while staying available for
    /// the whole run.
    static STRANDED_REPORT_WINDOW: AtomicU64 = AtomicU64::new(0);
    /// Identity of the last stranded set, so only a PERSISTENT strand
    /// (the same tasks, window after window) is reported.
    static LAST_STRANDED_SIG: AtomicU64 = AtomicU64::new(0);

    /// Most tasks one dump lists (see [`dump`]).
    const CENSUS_MAX: usize = 32;

    /// Command-line policy, parsed once (the command line does not change
    /// after boot, and this is read from a timer tick). The lockup detectors'
    /// settings can change and live in [`LOCKUP_CONFIG`].
    #[derive(Clone, Copy)]
    struct Params {
        /// `hung_task_timeout_secs` in ns; 0 disables the hung-task check.
        hung_timeout_ns: u64,
        /// `workqueue.watchdog_thresh` in ns; 0 disables the
        /// runnable-but-not-dispatched report.
        runnable_thresh_ns: u64,
        hung_task_panic: bool,
        /// Linux's `rcu_cpu_stall_panic` (warn-and-continue by default).
        rcu_stall_panic: bool,
    }

    static PARAMS: narf_lib::sync::OnceLock<Params> = narf_lib::sync::OnceLock::new();

    fn params() -> Params {
        *PARAMS.get_or_init(|| {
            let args = narf_boot::args();
            let num = |name: &str| args.value(name).and_then(|v| v.trim().parse::<i64>().ok());
            let on = |name: &str| num(name).is_some_and(|v| v != 0);
            let hung_secs = num("sysctl.kernel.hung_task_timeout_secs")
                .map_or(narf_userspace::task::HUNG_TASK_TIMEOUT_SECS, |v| {
                    v.max(0) as u64
                });
            // -1 = unlimited, as `sysctl_hung_task_warnings`.
            let warnings = num("sysctl.kernel.hung_task_warnings").map_or(
                narf_userspace::task::HUNG_TASK_WARNINGS,
                |v| if v < 0 { u64::MAX } else { v as u64 },
            );
            HUNG_WARNINGS.store(warnings, Ordering::Relaxed);
            let runnable_secs =
                num("workqueue.watchdog_thresh").map_or(RUNNABLE_THRESH_SECS, |v| v.max(0) as u64);
            Params {
                hung_timeout_ns: hung_secs.saturating_mul(1_000_000_000),
                runnable_thresh_ns: runnable_secs.saturating_mul(1_000_000_000),
                hung_task_panic: on("hung_task_panic"),
                rcu_stall_panic: args.has_flag("rcu_stall_panic")
                    || args.value("rcu_stall_panic") == Some("1"),
            }
        })
    }

    /// Called from the timer-tick path with the interrupted CPL3-or-not
    /// `cs` and `rip`. Records this CPU's last RIP/CPL, then (rate-limited
    /// to ~once/second, on whatever CPU ticks) runs the detectors.
    pub fn tick(cs: u64, rip: u64) {
        let Some(st) = state() else {
            return;
        };
        let cpu = narf_lib::percpu::current_cpu();
        if let Some(c) = st.cpus.get(cpu) {
            c.last_stage.store(1, Ordering::Relaxed);
            c.last_rip.store(rip, Ordering::Relaxed);
            c.last_cpl.store((cs & 3) as u8, Ordering::Relaxed);
            c.last_task
                .store(narf_scheduler::current_task_id().raw(), Ordering::Relaxed);
            arm_wd_timer(c, &LOCKUP_CONFIG.settings());
        }
        // User-mode sampling profile. The census can say a task is
        // COMPUTING rather than stalled; only this says what it is
        // computing. Ticks that interrupted the kernel are skipped — a
        // kernel RIP is not the target's own code.
        #[cfg(feature = "unix-latency-trace")]
        if cs & 3 == 3 {
            narf_userspace::task::dbg_profile_sample(narf_scheduler::current_task_id().raw(), rip);
        }
        // Starved-accept attribution for the UNIXENQ/UNIXACC latency trace,
        // on its own cadence: the accept starvation it observes happens
        // minutes into the desktop session.
        //
        // Silent unless some AF_UNIX listener is actually holding an
        // unaccepted connection at the sample instant, which is exactly
        // what a long connect->accept gap is made of.
        #[cfg(feature = "unix-latency-trace")]
        {
            static SWEEP_CYCLES: AtomicU64 = AtomicU64::new(0);
            let now = narf_scheduler::narf_time::now_cycles();
            let last = SWEEP_CYCLES.load(Ordering::Relaxed);
            // ~2 s: fast enough to catch a transient queue, slow enough
            // that the synchronous serial console does not itself become
            // the reason the acceptor is late.
            if now.wrapping_sub(last) >= narf_scheduler::narf_time::ns_to_cycles(2_000_000_000)
                && SWEEP_CYCLES
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                narf_userspace::socket::unix_listener_stall_sweep();
                // A process can freeze with NO client waiting on it — kwin
                // has been observed going flat before the first wayland
                // client even launches, and the listener sweep is silent in
                // that case because nothing is pending. Report every parked
                // task periodically so a freeze is attributable whether or
                // not anyone is knocking. Every 5th sweep (~10 s) to keep
                // the synchronous console from becoming the perturbation.
                static CENSUS_N: AtomicU64 = AtomicU64::new(0);
                let n = CENSUS_N.fetch_add(1, Ordering::Relaxed);
                if n % 5 == 0 {
                    narf_userspace::task::dbg_park_census("");
                }
                // The full roster, more sparsely (~30 s): it is what
                // resolves a parent's `wantpid=N` to an actual child, and
                // it sees children the park census cannot — a RUNNING
                // child is in no park at all.
                if n % 15 == 0 {
                    narf_userspace::task::dbg_proc_roster();
                    // Measured tick rate, with the interval MEASURED rather
                    // than assumed.
                    //
                    // Two bad readings came out of assuming it. `d_ktick`
                    // (perf) counts timer INTERRUPTS, which includes every
                    // early arm the timer wheel requests for a parked task's
                    // ~1 ms re-poll — so it runs far above the periodic rate
                    // by design. And the boot's `clockevent … (probe: N
                    // ticks)` line is an ABSOLUTE counter, not a rate;
                    // dividing it by the probe window is meaningless because
                    // `probe_fires` returns on the FIRST tick it sees.
                    //
                    // `apic::timer_ticks()` counts only genuine periodic
                    // expiries (`on_timer_tick` bumps it solely when
                    // `now >= periodic_next`), so this ratio is the real
                    // configured tick rate and can be compared directly
                    // against the 1000 Hz `select_primary` asks for.
                    static LAST_TICK: AtomicU64 = AtomicU64::new(0);
                    static LAST_NS: AtomicU64 = AtomicU64::new(0);
                    let t = narf_interrupts::x86_64::apic::timer_ticks();
                    let ns = narf_scheduler::narf_time::monotonic_ns();
                    let pt = LAST_TICK.swap(t, Ordering::Relaxed);
                    let pns = LAST_NS.swap(ns, Ordering::Relaxed);
                    if pns != 0 && ns > pns {
                        let dt = t.saturating_sub(pt);
                        let dms = (ns - pns) / 1_000_000;
                        let _ = writeln!(
                            TrapWriter,
                            "TICKRATE periodic={dt} over_ms={dms} hz_all_cpus={}",
                            if dms > 0 { dt * 1000 / dms } else { 0 }
                        );
                    }
                }
            }
        }
        // The per-CPU `narf_lib::perf` software counters (the per-CPU timer
        // ticks the hard-lockup detector reads, and `syscalls` in the dump)
        // only increment while perf is ENABLED. The perf-dump tick enables
        // it, but that's a separate feature; the watchdog must enable it
        // itself.
        if !narf_lib::perf::enabled() {
            narf_lib::perf::set_enabled(true);
            // The strand detector needs parked tasks to record their poll
            // fd set; that recording is off by default because it costs
            // atomic stores on every poll park.
            narf_userspace::user_task::enable_poll_wait_recording();
        }
        let now = narf_scheduler::narf_time::now_cycles();
        // ~1 s cadence.
        let window = narf_scheduler::narf_time::ns_to_cycles(1_000_000_000);
        let last = LAST_CHECK_CYCLES.load(Ordering::Relaxed);
        if now.wrapping_sub(last) < window {
            return;
        }
        // Only one CPU advances the check per window (CAS the timestamp).
        if LAST_CHECK_CYCLES
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let wc = WINDOWS.fetch_add(1, Ordering::Relaxed) + 1;
        let now_ns = narf_scheduler::narf_time::monotonic_ns();
        let p = params();
        const RCU_CRITICAL_NS: u64 = 1_000_000_000;
        let rcu_stalled = narf_rcu::stalled_cpu_mask(now_ns, RCU_CRITICAL_NS);
        if !rcu_stalled.is_empty() && !RCU_REPORTED.swap(true, Ordering::Relaxed) {
            let _ = writeln!(
                TrapWriter,
                "STALL-WD: RCU quiescent-state timeout cpus={}",
                rcu_stalled.list()
            );
            dump();
            // Linux warns on an RCU CPU stall and continues, and panics only
            // when asked (`rcupdate.rcu_cpu_stall_panic=1` /
            // `kernel.panic_on_rcu_stall`). Match that, because a stall is
            // frequently a SYMPTOM of something still worth inspecting: a
            // long spin under a contended lock trips this while the machine
            // is otherwise diagnosable, and panicking destroys exactly the
            // live state that identifies the culprit.
            if p.rcu_stall_panic {
                panic!("STALL-WD: RCU quiescent-state timeout");
            }
        }
        irq_sample(st);
        lockup_check(st, now_ns, &LOCKUP_CONFIG.settings());
        runnable_check(st, &p);
        long_run_delay_check(st);
        hung_task_check(now_ns, &p);
        // Past boot (window 20 ≈ 20 s uptime): early-boot readiness churn is
        // not a lost wakeup.
        if wc > 20 {
            stranded_check(wc);
        }
    }

    pub fn stage(value: u8) {
        if let Some(c) = cpu_wd(narf_lib::percpu::current_cpu()) {
            c.last_stage.store(value, Ordering::Relaxed);
        }
    }

    /// `[comm:pid]` of the task a CPU last ticked in, as Linux's soft-lockup
    /// line names `current`. Never waits for a lock.
    struct TaskName(u64);

    impl core::fmt::Display for TaskName {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            if self.0 == 0 {
                // The executor itself (Linux's `swapper/N`).
                return f.write_str("executor:0");
            }
            let mut comm = [0u8; 16];
            let n = narf_userspace::handlers::proc_comm_of_task_into(self.0, &mut comm);
            let comm = core::str::from_utf8(&comm[..n]).unwrap_or("?");
            match narf_userspace::task::try_with_task(self.0, |t| t.pid.load(Ordering::Relaxed)) {
                Some(pid) => write!(f, "{comm}:{pid}"),
                // Not a user task (or its registry shard is busy).
                None => write!(f, "task-{}:0", self.0),
            }
        }
    }

    /// `comm:pid` of a scheduler task for a report: a user task's comm and
    /// pid, or for a kernel task (no comm) the last path segment of its
    /// future's type name and its task id, as Linux names a kthread.
    /// `origin` is the type name when the caller already has it. Never
    /// waits for a lock.
    struct KTaskName {
        task: u64,
        origin: Option<&'static str>,
    }

    impl core::fmt::Display for KTaskName {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            if self.task == 0 || narf_userspace::task::try_with_task(self.task, |_| ()).is_some() {
                return core::fmt::Display::fmt(&TaskName(self.task), f);
            }
            let origin = self
                .origin
                .or_else(|| narf_scheduler::dbg_task_origin(self.task).map(|(o, _)| o))
                .unwrap_or("kworker");
            write!(f, "{}:{}", narf_scheduler::origin_comm(origin), self.task)
        }
    }

    /// `%pS` for a dump line: `name+0xoff/0xsize` when `addr` is kernel
    /// text covered by the embedded symbol table, else `?` (user addresses,
    /// an image without a table). Allocation-free, so safe from the tick.
    struct Sym(u64);

    impl core::fmt::Display for Sym {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let mut name = narf_observability::kallsyms::NameBuf::new();
            match narf_observability::kallsyms::lookup(self.0, &mut name) {
                Some((_, off, size)) => {
                    let name = name.as_str().unwrap_or("?");
                    match size {
                        Some(size) => write!(f, "{name}+{off:#x}/{size:#x}"),
                        None => write!(f, "{name}+{off:#x}"),
                    }
                }
                None => f.write_str("?"),
            }
        }
    }

    // ── per-CPU hard-IRQ share ─────────────────────────────────────────
    //
    // Every check window samples each CPU's interrupt counts (the dispatch
    // table's per-CPU fire counts, which every vector >= 32 passes through:
    // device MSIs, the local timer, IPIs), its hard-IRQ time and its
    // soft-masked arrivals, and keeps the window's rates for the dump. An
    // interrupt storm on one CPU looks like a crawling executor, not a
    // lockup — the CPU still schedules between interrupts — so every dump
    // and lockup report says how much of each CPU interrupts are taking.

    /// Each vector's all-CPU count at the last window: an unchanged vector
    /// skips the per-CPU reads.
    static IRQ_GLOBAL_BASE: [AtomicU64; NVEC] = [const { AtomicU64::new(0) }; NVEC];
    /// Cycle counter at the last window; 0 before the first.
    static IRQ_LAST_CYC: AtomicU64 = AtomicU64::new(0);
    static IRQ_WINDOW_MS: AtomicU64 = AtomicU64::new(0);

    /// Pack a top-vector entry: vector in the top byte, rate below.
    fn pack_top(vector: u8, rate: u64) -> u64 {
        ((vector as u64) << 56) | rate.min((1 << 56) - 1)
    }

    /// Sample every CPU's interrupts over the window just ended and report
    /// a sustained storm. Lock-free reads and relaxed stores only; no
    /// allocation.
    fn irq_sample(st: &State) {
        let now = narf_scheduler::narf_time::now_cycles();
        let last = IRQ_LAST_CYC.swap(now, Ordering::Relaxed);
        let elapsed_cyc = now.saturating_sub(last);
        let elapsed_ns = narf_scheduler::narf_time::cycles_to_ns(elapsed_cyc);
        // The vectors that fired anywhere this window; only they are read
        // per CPU. A vector whose total did not move moved on no CPU.
        let mut changed = [0u64; NVEC.div_ceil(64)];
        for (v, global) in IRQ_GLOBAL_BASE.iter().enumerate() {
            let total = narf_interrupts::fire_count(v as u8);
            if global.swap(total, Ordering::Relaxed) != total {
                changed[v / 64] |= 1 << (v % 64);
            }
        }
        let fired = || {
            changed.iter().enumerate().flat_map(|(w, &bits)| {
                (0..64)
                    .filter(move |b| bits & (1 << b) != 0)
                    .map(move |b| w * 64 + b)
            })
        };
        // One CPU at a time, so the scratch is one share, not one per CPU.
        for (cpu, c) in st.cpus.iter().enumerate() {
            let mut share = IrqShare::default();
            for v in fired() {
                let count = narf_interrupts::fire_count_on_cpu(v as u8, cpu);
                let delta = count.wrapping_sub(c.irq_base[v].swap(count, Ordering::Relaxed));
                share.add(v as u8, delta);
            }
            if last == 0 {
                // The first window only takes the baseline.
                continue;
            }
            if cpu != 0 && !narf_lib::smp::is_online(cpu as u32) {
                continue;
            }
            let hard = narf_scheduler::hardirq_cycles(narf_scheduler::CpuId(cpu as u32));
            let hard_delta = hard.saturating_sub(c.irq_hard_base.swap(hard, Ordering::Relaxed));
            let masked = narf_interrupts::dispatch::masked_arrivals_on_cpu(cpu);
            let masked_delta =
                masked.saturating_sub(c.irq_masked_base.swap(masked, Ordering::Relaxed));
            c.irq_rate
                .store(per_sec(share.total, elapsed_ns), Ordering::Relaxed);
            c.irq_hard_pm
                .store(permille(hard_delta, elapsed_cyc), Ordering::Relaxed);
            c.irq_masked_rate
                .store(per_sec(masked_delta, elapsed_ns), Ordering::Relaxed);
            for (slot, &(v, count)) in c.irq_top.iter().zip(share.top.iter()) {
                slot.store(pack_top(v, per_sec(count, elapsed_ns)), Ordering::Relaxed);
            }
            let busiest = share
                .busiest()
                .map(|(v, count)| (v, per_sec(count, elapsed_ns)));
            if let Some((v, windows)) = st.storm.observe(cpu, busiest) {
                let rate = busiest.map_or(0, |(_, r)| r);
                let _ = writeln!(
                    TrapWriter,
                    "irq storm: CPU#{cpu} vector {v} ({}) at {rate}/s for {windows} windows",
                    narf_interrupts::dispatch::handler_name_try(v).unwrap_or("?"),
                );
                irq_line(cpu);
            }
        }
        if last != 0 {
            IRQ_WINDOW_MS.store(elapsed_ns / 1_000_000, Ordering::Relaxed);
        }
    }

    /// One CPU's interrupt share over the last window, for the dump and
    /// the lockup reports. One `writeln!`, so one record: it reaches the
    /// console whole, never split by another CPU's line.
    fn irq_line(cpu: usize) {
        let Some(c) = cpu_wd(cpu) else {
            return;
        };
        let pm = c.irq_hard_pm.load(Ordering::Relaxed);
        let _ = writeln!(
            TrapWriter,
            "STALL-WD   irq cpu={cpu} rate={}/s hardirq={}.{}% masked_arrivals={}/s window_ms={} top={}",
            c.irq_rate.load(Ordering::Relaxed),
            pm / 10,
            pm % 10,
            c.irq_masked_rate.load(Ordering::Relaxed),
            IRQ_WINDOW_MS.load(Ordering::Relaxed),
            TopVectors(c),
        );
    }

    /// The `top=` field of [`irq_line`]: `vector:rate/s(handler) ...`, or
    /// `none`.
    struct TopVectors(&'static CpuWd);

    impl core::fmt::Display for TopVectors {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let mut any = false;
            for slot in &self.0.irq_top {
                let packed = slot.load(Ordering::Relaxed);
                let (v, rate) = ((packed >> 56) as u8, packed & ((1 << 56) - 1));
                if rate == 0 {
                    continue;
                }
                any = true;
                write!(
                    f,
                    "{v}:{rate}/s({}) ",
                    narf_interrupts::dispatch::handler_name_try(v).unwrap_or("-"),
                )?;
            }
            if !any {
                f.write_str("none")?;
            }
            Ok(())
        }
    }

    /// Linux's soft/hard-lockup detectors over every CPU (see the module
    /// note). The checking CPU samples the others, like the buddy detector.
    fn lockup_check(st: &State, now_ns: u64, p: &LockupSettings) {
        if !st.lockup.begin_round(now_ns, p.thresh_ns) {
            return;
        }
        let reporter = narf_lib::percpu::current_cpu();
        let mut dump_due = false;
        let mut soft = false;
        let mut hard = false;
        for (cpu, c) in st.cpus.iter().enumerate() {
            let online = cpu == 0 || narf_lib::smp::is_online(cpu as u32);
            let (passes, halted) = narf_scheduler::dbg_cpu_sched_passes(cpu);
            let perf = narf_lib::perf::snapshot_cpu(cpu);
            let sample = CpuSample {
                // A CPU is watched once its executor has scheduled.
                online: online && passes != 0,
                halted,
                sched_passes: passes,
                timer_ticks: perf.user_ticks.wrapping_add(perf.kernel_ticks),
                // Only a halted CPU is judged on it (an executor lockup).
                runnable: halted && narf_scheduler::dbg_cpu_runnable(cpu),
            };
            let task = TaskName(c.last_task.load(Ordering::Relaxed));
            match st.lockup.observe(cpu, &sample, now_ns, p.thresh_ns) {
                None => {}
                Some(Lockup::Soft { .. } | Lockup::Stalled { .. }) if !p.soft => {}
                Some(Lockup::Soft { stuck_ns, first }) => {
                    let _ = writeln!(
                        TrapWriter,
                        "BUG: soft lockup - CPU#{cpu} stuck for {}s! [{task}]",
                        stuck_ns / 1_000_000_000
                    );
                    irq_line(cpu);
                    soft |= p.soft_lockup_panics(stuck_ns);
                    dump_due |= first;
                }
                Some(Lockup::Stalled { stuck_ns, first }) => {
                    // Linux `BUG: workqueue lockup - pool cpus=N ... stuck
                    // for Ns!`: halted over work it was never kicked for.
                    let _ = writeln!(
                        TrapWriter,
                        "BUG: executor lockup - CPU#{cpu} idle with runnable work for {}s! [{task}]",
                        stuck_ns / 1_000_000_000
                    );
                    irq_line(cpu);
                    dump_due |= first;
                }
                Some(Lockup::Hard { .. }) if !p.hard => {}
                Some(Lockup::Hard { stuck_ns }) => {
                    let _ = writeln!(
                        TrapWriter,
                        "CPU{reporter}: Watchdog detected hard LOCKUP on cpu {cpu} (no timer interrupt for {}s) [{task}]",
                        stuck_ns / 1_000_000_000
                    );
                    irq_line(cpu);
                    hard = true;
                    dump_due = true;
                }
            }
        }
        if dump_due {
            dump();
        }
        // `watchdog_hardlockup_check`, whose buddy detector panics on the
        // CPU that found the lockup.
        if hard && p.hardlockup_panic {
            panic!("Hard LOCKUP");
        }
        if soft {
            panic!("softlockup: hung tasks");
        }
    }

    /// A task that waited at least a second between its wake and running: a
    /// wake whose kick never reached its CPU (rescued by a later interrupt,
    /// at worst the watchdog hrtimer) or a CPU that stopped scheduling. The
    /// scheduler keeps each CPU's longest such delay; report and clear it.
    fn long_run_delay_check(st: &State) {
        for cpu in 0..st.cpus.len() {
            if cpu != 0 && !narf_lib::smp::is_online(cpu as u32) {
                continue;
            }
            if let Some((task, ns)) = narf_scheduler::dbg_take_long_run_delay(cpu) {
                let _ = writeln!(
                    TrapWriter,
                    "sched: CPU#{cpu} ran [{}] {} ms after its wake",
                    TaskName(task),
                    ns / 1_000_000
                );
            }
        }
    }

    /// Linux's workqueue watchdog (`wq_watchdog_timer_fn`) per task: on each
    /// CPU, the task that has been runnable longest without being
    /// dispatched, once it has waited `workqueue.watchdog_thresh`. Reported
    /// once per stall, with the CPU's state and the full dump (whose NMI
    /// sample names where the CPU is instead): Linux follows a workqueue
    /// lockup with `show_cpu_pool_hog`'s backtrace of what holds the CPU.
    fn runnable_check(st: &State, p: &Params) {
        let thresh = narf_scheduler::narf_time::ns_to_cycles(p.runnable_thresh_ns);
        let now = narf_scheduler::narf_time::now_cycles();
        let mut dump_due = false;
        for (cpu, c) in st.cpus.iter().enumerate() {
            let online = cpu == 0 || narf_lib::smp::is_online(cpu as u32);
            let oldest = if online && p.runnable_thresh_ns != 0 {
                narf_scheduler::dbg_oldest_runnable(cpu)
            } else {
                None
            };
            let sample = oldest.map(|o| RunnableSample {
                task: o.task,
                since: o.since_cycles,
            });
            let (Some(o), Some(waited)) = (oldest, st.runnable.observe(cpu, sample, now, thresh))
            else {
                continue;
            };
            let _ = writeln!(
                TrapWriter,
                "BUG: CPU#{cpu}: task [{}] runnable for {}s without running",
                KTaskName {
                    task: o.task,
                    origin: Some(o.origin),
                },
                narf_scheduler::narf_time::cycles_to_ns(waited) / 1_000_000_000
            );
            let current = narf_scheduler::dbg_cpu_current_task(cpu);
            let (passes, halted) = narf_scheduler::dbg_cpu_sched_passes(cpu);
            let _ = writeln!(
                TrapWriter,
                "      task={} queued={} spawned={}:{} affinity={} allowed_here={} origin={}",
                o.task,
                o.hold.as_str(),
                o.site.file(),
                o.site.line(),
                o.affinity.list(),
                o.allowed,
                o.origin
            );
            let rip = c.last_rip.load(Ordering::Relaxed);
            let _ = writeln!(
                TrapWriter,
                "      CPU#{cpu}: current=[{}] halted={halted} sched_passes={passes} last_tick_rip={:#x} ({})",
                KTaskName {
                    task: current,
                    origin: None,
                },
                rip,
                Sym(rip),
            );
            irq_line(cpu);
            dump_due = true;
        }
        if dump_due {
            dump();
        }
    }

    /// Linux's khungtaskd: every `hung_task_timeout_secs`, report tasks that
    /// have sat in one uninterruptible wait for at least that long — user
    /// tasks parked in a synchronous kernel wait, and kernel tasks blocked
    /// on an async mutex or a btrfs transaction gate.
    fn hung_task_check(now_ns: u64, p: &Params) {
        if p.hung_timeout_ns == 0 {
            return;
        }
        let last = HUNG_LAST_SCAN_NS.load(Ordering::Relaxed);
        if last != 0 && now_ns.saturating_sub(last) < p.hung_timeout_ns {
            return;
        }
        HUNG_LAST_SCAN_NS.store(now_ns.max(1), Ordering::Relaxed);
        let warned = HUNG_WARNINGS.load(Ordering::Relaxed) != 0;
        let hung =
            narf_userspace::task::check_hung_tasks(now_ns, p.hung_timeout_ns, &HUNG_WARNINGS)
                + narf_userspace::task::check_hung_kernel_tasks(
                    now_ns,
                    p.hung_timeout_ns,
                    &HUNG_WARNINGS,
                );
        if hung == 0 {
            return;
        }
        // Linux follows a round that warned with the held-locks report
        // (`sys_info(SYS_INFO_LOCKS)`); the state dump is NARF's.
        if warned {
            dump();
        }
        if p.hung_task_panic {
            panic!("hung_task: blocked tasks");
        }
    }

    /// A single wedged task does not stall the system: other tasks keep
    /// waking on timers, so the CPUs keep scheduling and no lockup is ever
    /// reported. That is how a compositor can sit parked forever while its
    /// own epoll set reports work and nothing anywhere reports a problem.
    ///
    /// Ask the narrower question every window instead: is some parked task
    /// being told it is ready, repeatedly, and still not running? Requiring
    /// the SAME task to stay in that state across consecutive windows keeps
    /// the ordinary race — ready between the scan and the wake — from
    /// reporting anything, since that resolves within one window.
    /// Report repeatedly, SPACED rather than capped: the first strand is
    /// not necessarily the interesting one.
    fn stranded_check(wc: u64) {
        const STRAND_REPORT_SPACING_WINDOWS: u64 = 60;
        let last_report = STRANDED_REPORT_WINDOW.load(Ordering::Relaxed);
        let report_due =
            last_report == 0 || wc.saturating_sub(last_report) >= STRAND_REPORT_SPACING_WINDOWS;
        if !report_due {
            return;
        }
        let mut stranded = narf_userspace::task::dbg_stranded_wakes();
        // A glib main loop parks in ppoll, not epoll_wait, so the
        // epoll-only view above cannot see the compositor at all.
        let poll_waiters = narf_userspace::task::dbg_stranded_poll_waiters();
        // Any line emitted below opens a fresh spacing interval. Without
        // this the poll-waiter path never records a report, so
        // `report_due` stays true and a persistent strand prints on
        // EVERY window.
        if !poll_waiters.is_empty() {
            STRANDED_REPORT_WINDOW.store(wc, Ordering::Relaxed);
        }
        for (tid, pid, fd, revents, checks, deadline, netio, waitchild, stopped, scans) in
            poll_waiters
        {
            let _ = writeln!(
                TrapWriter,
                "STALL-WD poll-stranded tid={tid} pid={pid} fd={fd} revents={revents:#x} park_checks={checks} scans={scans} deadline={deadline:#x} netio={netio} waitchild={waitchild} stopped={stopped}"
            );
            // Scheduler-side half of the verdict. `awake` says whether
            // the wake reached the slot; queue ownership and affinity
            // distinguish a misplaced slot without hot-path counters.
            match narf_scheduler::dbg_slot_state(tid) {
                Some((awake, home, qlen, aff, qcpu, allowed)) => {
                    let _ = writeln!(
                        TrapWriter,
                        "STALL-WD   slot tid={tid} awake={awake} home_cpu={home} qlen={qlen} aff={} queued_on={qcpu} cpu_allowed={allowed}",
                        aff.list()
                    );
                }
                None => {
                    let _ = writeln!(
                        TrapWriter,
                        "STALL-WD   slot tid={tid} NOT QUEUED — no ready-queue slot owns this task"
                    );
                }
            }
            stranded.push((tid, pid, fd as u32));
        }
        let signature = stranded.iter().fold(0u64, |acc, (tid, _, epfd)| {
            acc ^ (tid.rotate_left(17) ^ (*epfd as u64))
        });
        if !stranded.is_empty() && signature == LAST_STRANDED_SIG.swap(signature, Ordering::Relaxed)
        {
            let n = STRAND_STREAK.fetch_add(1, Ordering::Relaxed) + 1;
            if n >= 3 {
                STRANDED_REPORT_WINDOW.store(wc, Ordering::Relaxed);
                STRAND_STREAK.store(0, Ordering::Relaxed);
                let _ = writeln!(
                    TrapWriter,
                    "STALL-WD: {} parked task(s) held a READY epoll set across {n} windows — lost wakeup, not idle",
                    stranded.len()
                );
                for (tid, pid, epfd) in stranded {
                    let _ = writeln!(
                        TrapWriter,
                        "STALL-WD stranded tid={tid} pid={pid} epfd={epfd}"
                    );
                }
                if !STRANDED_DUMPED.swap(true, Ordering::Relaxed) {
                    dump();
                }
            }
        } else {
            STRAND_STREAK.store(0, Ordering::Relaxed);
            LAST_STRANDED_SIG.store(signature, Ordering::Relaxed);
        }
    }

    /// The state dump every report carries. Bounded: one line per online
    /// CPU plus its ready slots (`DBG_READY_SLOTS_MAX`), the wheel, perf
    /// and virtio-blk lines, and at most [`CENSUS_MAX`] task lines — the
    /// tasks that are NOT parked in an interruptible wait, because a
    /// healthy interruptible park is what every idle task looks like and
    /// says nothing about a stall.
    fn dump() {
        let Some(st) = state() else {
            return;
        };
        let reporter = narf_lib::percpu::current_cpu();
        let (ipi_sent, ipi_skip) = narf_scheduler::dbg_resched_counts();
        let _ = writeln!(
            TrapWriter,
            "STALL-WD: scheduler state (syscalls={}, progress={}); reporter_cpu={reporter}; resched_ipi_sent={ipi_sent} resched_skip_not_halted={ipi_skip}; per-CPU state:",
            narf_lib::perf::snapshot().syscalls,
            narf_scheduler::forward_progress_count()
        );
        // Stuck-CPU probe: a CPU spinning with IF=0 never updates its trap-entry
        // LAST_RIP, hiding the spin site. NMI every non-reporter CPU that is
        // awake (NMI is non-maskable → lands anyway); its NMI handler records
        // the live RIP into NMI_RIP, printed below. A locked-up CPU need not
        // have anything else queued, so being awake is reason enough. Bounded
        // wait for the samples.
        {
            let mut targeted = narf_lib::cpumask::CpuMask::EMPTY;
            for (cpu, c) in st.cpus.iter().enumerate() {
                if cpu == reporter || (cpu != 0 && !narf_lib::smp::is_online(cpu as u32)) {
                    continue;
                }
                let (_, halted) = narf_scheduler::dbg_cpu_sched_passes(cpu);
                if halted {
                    continue; // idle in HLT with interrupts on — not a spin
                }
                if let Some(apic) = narf_acpi::apic_id_of_cpu(cpu) {
                    c.nmi_mark
                        .store(c.nmi_seq.load(Ordering::Acquire), Ordering::Relaxed);
                    // SAFETY: LAPIC initialised at boot.
                    unsafe {
                        narf_interrupts::x86_64::apic::send_nmi_ipi(apic);
                    }
                    targeted.set(cpu);
                }
            }
            if !targeted.is_empty() {
                let now0 = narf_scheduler::narf_time::now_cycles();
                let deadline =
                    now0.wrapping_add(narf_scheduler::narf_time::ns_to_cycles(2_000_000));
                while narf_scheduler::narf_time::now_cycles() < deadline {
                    let mut pending = false;
                    for c in targeted.iter().filter_map(|cpu| st.cpus.get(cpu)) {
                        if c.nmi_seq.load(Ordering::Acquire) == c.nmi_mark.load(Ordering::Relaxed) {
                            pending = true;
                        }
                    }
                    if !pending {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
        }
        for (cpu, c) in st.cpus.iter().enumerate() {
            if cpu != 0 && !narf_lib::smp::is_online(cpu as u32) {
                continue;
            }
            let (depth, awake, halted, locked) = narf_scheduler::dbg_cpu_stall(cpu);
            let rip = c.last_rip.load(Ordering::Relaxed);
            let cpl = c.last_cpl.load(Ordering::Relaxed);
            let task = c.last_task.load(Ordering::Relaxed);
            let stage = c.last_stage.load(Ordering::Relaxed);
            let contended_lock = narf_lib::sync::contended_irq_lock(cpu);
            let nmi_rip = c.nmi_rip.load(Ordering::Relaxed);
            let nmi_cpl = (c.nmi_cs.load(Ordering::Relaxed) & 3) as u8;
            let verdict = if cpu == reporter {
                "REPORTING"
            } else if locked {
                "LOCK-HELD"
            } else if halted && awake > 0 {
                "LOST-WAKEUP"
            } else if !halted && awake > 0 {
                "SPIN-NOT-POLLING"
            } else if halted {
                "idle-halted"
            } else {
                "running"
            };
            let _ = writeln!(
                TrapWriter,
                "STALL-WD cpu={cpu} ready_depth={depth} awake={awake} halted={halted} queue_locked={locked} task={task} stage={stage} cpl={cpl} rip={rip:#x} ({}) nmi_rip={nmi_rip:#x} ({}) nmi_cpl={nmi_cpl} contended_irq_lock={contended_lock:#x} -> {verdict}",
                Sym(rip),
                Sym(nmi_rip),
            );
            irq_line(cpu);
            // The counts above say a halted CPU has runnable work; only the
            // per-slot state says which slot and why it is not running. An
            // awake slot with `allowed=false` is on a queue whose CPU its
            // affinity mask excludes. Bounded by `DBG_READY_SLOTS_MAX` — this
            // is a trap onto a synchronous console.
            for (tid, awake_flag, home, aff, allowed) in narf_scheduler::dbg_ready_slots(cpu) {
                let _ = writeln!(
                    TrapWriter,
                    "STALL-WD   ready cpu={cpu} tid={tid} awake={awake_flag} home_cpu={home} aff={} allowed={allowed}",
                    aff.list()
                );
            }
        }
        // Wheel + per-task park states: shows a task parked with an expired
        // (or absurdly far) deadline and whether a deliverable signal is
        // pending — the signature that root-caused the stress-ng --futex
        // SMP strand (finite futex park deaf to the parent's SIGALRM).
        let now_ns = narf_scheduler::narf_time::monotonic_ns();
        let now_cyc = narf_scheduler::narf_time::now_cycles();
        let nd = narf_scheduler::narf_time::hrtimer::next_event_cycles_any();
        let _ = writeln!(
            TrapWriter,
            "STALL-WD wheel: occ={} next={:?} now_cyc={now_cyc} now_ns={now_ns}",
            narf_scheduler::narf_time::hrtimer::nr_queued_all(),
            nd
        );
        // Perf state: a leaked live event keeps `drain_irq_samples` scanning on
        // every syscall dispatch (perf_event.rs), which can monopolize a CPU.
        // Lock-free reads only — a wedged CPU may hold the registry lock.
        let _ = writeln!(
            TrapWriter,
            "STALL-WD perf: active_events={} enabled={}",
            narf_userspace::perf_event::dbg_active_perf_events(),
            narf_lib::perf::enabled()
        );
        if let Some((sector, head, avail, last_used, device_used, free, status)) =
            narf_drivers_virtio::blk_pci::stalled_queue_snapshot()
        {
            let _ = writeln!(
                TrapWriter,
                "STALL-WD virtio-blk: sector={sector} head={head} avail={avail} last_used={last_used} device_used={device_used} free={free} status={status:#x}"
            );
        }
        let mut shown = 0usize;
        let mut omitted = 0usize;
        let mut idle = 0usize;
        for t in narf_userspace::task::dbg_park_snapshot() {
            let sig = narf_userspace::handlers::signal_pending_bits(t.tid);
            let dl_expired = t.deadline != 0 && t.deadline != u64::MAX && now_ns > t.deadline;
            // `strand=true` flags the smoking gun: a task in an interruptible
            // park with a deliverable pending signal that has NO signal waker
            // AND is in none of the deadline/io/child waits that would
            // otherwise re-poll it — i.e. nothing will rouse it to take the
            // signal.
            let strand = t.parked
                && !t.uninterruptible
                && sig != 0
                && !t.has_sigwaker
                && !t.netio
                && !t.waitchild
                && (t.deadline == 0 || t.deadline == u64::MAX);
            if t.parked && !t.uninterruptible && !strand && !dl_expired {
                idle += 1;
                continue;
            }
            if shown == CENSUS_MAX {
                omitted += 1;
                continue;
            }
            shown += 1;
            let (live_gen, futex_waiters) = if t.futex != 0 {
                narf_userspace::handlers::dbg_futex_state(t.futex_ns, t.futex)
            } else {
                (0, 0)
            };
            let _ = writeln!(
                TrapWriter,
                "STALL-WD task tid={} pid={} st={} d={} dl={} dl_expired={dl_expired} futex={:#x} futex_ns={:#x} futex_gen={}/{live_gen} futex_waiters={futex_waiters} futex_val={:#x} netio={} waitchild={} flock={:#x} parked={} sigwait={:#x} console_read={} epoll_fd={} has_sigwaker={} sigpend={sig:#x} strand={strand}",
                t.tid,
                t.pid,
                t.state,
                t.uninterruptible,
                t.deadline,
                t.futex,
                t.futex_ns,
                t.futex_gen,
                t.futex_val,
                t.netio,
                t.waitchild,
                t.flock,
                t.parked,
                t.sigwait,
                t.console_read,
                t.epoll_fd,
                t.has_sigwaker,
            );
        }
        let _ = writeln!(
            TrapWriter,
            "STALL-WD census: {shown} task(s) listed, {omitted} more not listed, {idle} in an interruptible park"
        );
    }
}

/// Feature-gated perf-stat dump: reads the per-CPU `narf_lib::perf` software
/// counters (summed) + the hardware PMU and prints a `perf stat`-style line
/// every ~3000 timer ticks. Off by default; build with `--features
/// perf-dump` for a profiling run. The counters themselves are always on.
#[cfg(feature = "perf-dump")]
mod perf_dump {
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_arch::x86_64::pmu;

    static PMUC: narf_lib::sync::IrqSafeSpinLock<Option<[pmu::PmuCounter; 4]>> =
        narf_lib::sync::IrqSafeSpinLock::new(None);
    /// Monotonic-ns timestamp of the last PERF/PCORE dump. `total_ticks()` sums
    /// every CPU's ticks, so a `% N`-tick gate races past its boundary ~cpu_count
    /// times faster than intended and floods the serial console — and each dump's
    /// per-CPU `writeln!`s run in the tick IRQ, so over-printing skews the very
    /// profile it feeds. Throttle the DUMP to wall-clock (~1/s); the per-tick RIP
    /// recording above stays cheap and unthrottled.
    static LAST_DUMP_NS: AtomicU64 = AtomicU64::new(0);
    // Last interrupted RIP / CPL per CPU, recorded every tick — shows WHERE a
    // busy core is spinning (addr2line the printed rip against narf-frame).
    // 16 bytes a CPU, only in a profiling build.
    const MAXC: usize = narf_lib::percpu::MAX_CPUS;
    static LAST_RIP: [AtomicU64; MAXC] = [const { AtomicU64::new(0) }; MAXC];
    static LAST_CPL: [AtomicU64; MAXC] = [const { AtomicU64::new(0) }; MAXC];

    pub fn on_tick(rip: u64, cs: u64) {
        let cpu = narf_lib::percpu::current_cpu();
        if cpu < MAXC {
            LAST_RIP[cpu].store(rip, Ordering::Relaxed);
            LAST_CPL[cpu].store(cs & 3, Ordering::Relaxed);
        }
        // Attach the profiler (enables the per-CPU tracepoints). Cheap guard
        // so we don't re-store the shared `enabled` flag every tick.
        if !narf_lib::perf::enabled() {
            narf_lib::perf::set_enabled(true);
        }
        let t = narf_lib::perf::total_ticks();
        if t == 0 {
            return;
        }
        // Dump at most ~once per wall-clock second (see LAST_DUMP_NS). The first
        // CPU to cross the interval claims it via CAS; the rest return.
        let now_ns = narf_scheduler::narf_time::monotonic_ns();
        let last = LAST_DUMP_NS.load(Ordering::Relaxed);
        if now_ns.saturating_sub(last) < 1_000_000_000
            || LAST_DUMP_NS
                .compare_exchange(last, now_ns, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let mut g = PMUC.lock();
        if g.is_none() {
            // One-shot diagnostic: why are the hardware counters zero under KVM?
            static PMU_DIAG: core::sync::atomic::AtomicBool =
                core::sync::atomic::AtomicBool::new(false);
            if !PMU_DIAG.swap(true, Ordering::Relaxed) {
                // SAFETY: CPL=0; leaf 0 + ext leaf 1 always defined on x86_64.
                let (v, ext, arch) = unsafe {
                    (
                        core::arch::x86_64::__cpuid(0),
                        core::arch::x86_64::__cpuid(0x8000_0001),
                        core::arch::x86_64::__cpuid(0x0A),
                    )
                };
                use core::fmt::Write as _;
                // SAFETY: CPL=0; ext leaf 0x80000022 (PerfMonV2) query is
                // always safe — returns zeros if unimplemented.
                let ext22 = unsafe { core::arch::x86_64::__cpuid(0x8000_0022) };
                let (v2, ctl_rb, gctl_rb, delta) = pmu::amd_kvm_selftest();
                let _ = writeln!(
                    narf_console::TrapWriter,
                    "PMU-DIAG detect={} vendor_ebx={:#x} ext1_ecx={:#x} perfctr_core={} arch_pmu_eax={:#x} v2_cpuid_eax={:#x}",
                    pmu::detect().is_some(),
                    v.ebx,
                    ext.ecx,
                    (ext.ecx >> 23) & 1,
                    arch.eax,
                    ext22.eax
                );
                let _ = writeln!(
                    narf_console::TrapWriter,
                    "PMU-SELFTEST v2={} ctl_readback={:#x} global_ctl_readback={:#x} counter_delta={}",
                    v2, ctl_rb, gctl_rb, delta
                );
            }
            // SAFETY: tick handler runs at CPL=0; single-CPU init.
            unsafe {
                if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
                    pmu::alloc_counter(pmu::PmuEvent::Instructions),
                    pmu::alloc_counter(pmu::PmuEvent::Cycles),
                    pmu::alloc_counter(pmu::PmuEvent::LlcMisses),
                    pmu::alloc_counter(pmu::PmuEvent::BranchMisses),
                ) {
                    *g = Some([a, b, c, d]);
                }
            }
        }
        let (i, c, l, b) = match g.as_ref() {
            // SAFETY: live counters from alloc_counter; CPL=0.
            Some(c) => unsafe {
                (
                    pmu::read(&c[0]),
                    pmu::read(&c[1]),
                    pmu::read(&c[2]),
                    pmu::read(&c[3]),
                )
            },
            None => (0, 0, 0, 0),
        };
        drop(g);
        let s = narf_lib::perf::snapshot();
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::TrapWriter,
            "PERF ctx={} sc={} pf={} | uTk={} kTk={} | instr={} cyc={} llc={} br={}",
            s.ctx,
            s.syscalls,
            s.page_faults,
            s.user_ticks,
            s.kernel_ticks,
            i,
            c,
            l,
            b
        );
        // Per-core breakdown: where is the work landing, and in what mode?
        // A serialization bottleneck shows as ticks/syscalls concentrated
        // on one or two cores with the rest idle. Cheap (a few reads +
        // one writeln per online CPU, only every 3000 ticks).
        for cpu in 0..narf_lib::smp::cpu_id_bound() {
            if cpu != 0 && !narf_lib::smp::is_online(cpu as u32) {
                continue;
            }
            let pc = narf_lib::perf::snapshot_cpu(cpu);
            if pc.user_ticks == 0 && pc.kernel_ticks == 0 && pc.syscalls == 0 {
                continue;
            }
            let rip = LAST_RIP[cpu].load(Ordering::Relaxed);
            let cpl = LAST_CPL[cpu].load(Ordering::Relaxed);
            let _ = writeln!(
                narf_console::TrapWriter,
                "PCORE cpu={} uTk={} kTk={} sc={} ctx={} pf={} cpl={} rip={:#x}",
                cpu,
                pc.user_ticks,
                pc.kernel_ticks,
                pc.syscalls,
                pc.ctx,
                pc.page_faults,
                cpl,
                rip
            );
        }
    }
}

/// The architecture-owned layout that `common_trap` builds before calling
/// Rust. Re-exported so existing frame consumers keep a stable path.
pub use narf_arch::x86_64::trap_frame::TrapFrame;

/// Zero one saved general-purpose register in a live trap frame.
///
/// `reg` is the x86_64 architectural register number — the same 0..=15
/// ModRM/REX encoding the JIT already emitted for the faulting instruction's
/// destination, so the BPF extable stores it verbatim and no translation table
/// is needed:
///
/// ```text
/// 0 rax   1 rcx   2 rdx   3 rbx   4 rsp   5 rbp   6 rsi   7 rdi
/// 8 r8    9 r9   10 r10  11 r11  12 r12  13 r13  14 r14  15 r15
/// ```
///
/// `rsp` (4) is refused: the CPU pushed it and `iretq` will reload it, so
/// zeroing it would return to a null stack. A JIT can never name `rsp` as a
/// load destination, but this is the trap handler and defending costs one
/// comparison.
#[cfg(target_arch = "x86_64")]
fn zero_trap_frame_gpr(frame: &mut TrapFrame, reg: u8) {
    match reg {
        0 => frame.rax = 0,
        1 => frame.rcx = 0,
        2 => frame.rdx = 0,
        3 => frame.rbx = 0,
        // 4 == rsp: deliberately not writable, see above.
        5 => frame.rbp = 0,
        6 => frame.rsi = 0,
        7 => frame.rdi = 0,
        8 => frame.r8 = 0,
        9 => frame.r9 = 0,
        10 => frame.r10 = 0,
        11 => frame.r11 = 0,
        12 => frame.r12 = 0,
        13 => frame.r13 = 0,
        14 => frame.r14 = 0,
        15 => frame.r15 = 0,
        _ => {}
    }
}

/// Kernel core-dump: on a fatal exception, stream a minimal ELF core
/// (`NT_PRSTATUS` registers + a `PT_LOAD` of the live kernel stack) out COM2
/// (0x2F8). Route COM2 to a host file with QEMU `-serial file:<path>` (it is
/// the kernel's 2nd serial; the console stays on COM1), then analyze with
/// `gdb target/x86_64-unknown-none/debug/narf-frame <path>` for a real
/// backtrace of a kernel crash (e.g. the SMP rip=0x3 #UD). A user-process
/// coredump can't capture this — the smash is on the kernel stack.
#[cfg(target_arch = "x86_64")]
mod kcore {
    use super::TrapFrame;
    use core::arch::asm;

    const COM2: u16 = 0x2F8;

    #[inline]
    unsafe fn outb(port: u16, val: u8) {
        // SAFETY: `out` to a fixed legacy ISA I/O port; no memory access.
        unsafe {
            asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
        }
    }
    #[inline]
    unsafe fn inb(port: u16) -> u8 {
        let v: u8;
        // SAFETY: `in` from a fixed legacy ISA I/O port; no memory access.
        unsafe {
            asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack, preserves_flags));
        }
        v
    }
    unsafe fn init() {
        // SAFETY: programs the COM2 UART via legacy ISA port I/O.
        unsafe {
            outb(COM2 + 1, 0x00); // no IRQs
            outb(COM2 + 3, 0x80); // DLAB
            outb(COM2, 0x01); // 115200 lo
            outb(COM2 + 1, 0x00); // hi
            outb(COM2 + 3, 0x03); // 8N1
            outb(COM2 + 2, 0xC7); // FIFO
            outb(COM2 + 4, 0x0B); // DTR/RTS/OUT2
        }
    }
    unsafe fn put(b: u8) {
        // SAFETY: polls the COM2 LSR then writes its data port (port I/O only).
        unsafe {
            let mut spin = 0u32;
            while inb(COM2 + 5) & 0x20 == 0 {
                spin += 1;
                if spin > 2_000_000 {
                    break;
                }
            }
            outb(COM2, b);
        }
    }
    unsafe fn put_bytes(s: &[u8]) {
        for &b in s {
            // SAFETY: `put` writes the COM2 data port.
            unsafe { put(b) };
        }
    }
    unsafe fn u16le(v: u16) {
        // SAFETY: `put_bytes` writes the COM2 data port.
        unsafe { put_bytes(&v.to_le_bytes()) };
    }
    unsafe fn u32le(v: u32) {
        // SAFETY: `put_bytes` writes the COM2 data port.
        unsafe { put_bytes(&v.to_le_bytes()) };
    }
    unsafe fn u64le(v: u64) {
        // SAFETY: `put_bytes` writes the COM2 data port.
        unsafe { put_bytes(&v.to_le_bytes()) };
    }

    /// Whether a UART answers at COM2: its scratch register keeps a byte
    /// (Linux `autoconfig`). A port that never reports room in its FIFO would
    /// hold up the panic for hours.
    unsafe fn present() -> bool {
        const SCRATCH: u16 = COM2 + 7;
        // SAFETY: the scratch register has no effect on the UART.
        unsafe {
            outb(SCRATCH, 0x5A);
            inb(SCRATCH) == 0x5A
        }
    }

    /// Stream the ELF core for `frame` out COM2. `stack_end` is one past the
    /// last mapped byte of the stack the exception was taken on.
    pub unsafe fn dump(frame: &TrapFrame, stack_end: u64) {
        // SAFETY: fatal-path COM2 port I/O plus read_volatile of the live
        // kernel stack window (guarded canonical range below).
        unsafe {
            if !present() {
                return;
            }
            init();
            // 4 pages from rsp's page upward (the kernel stack grows down,
            // so the live caller frames sit at/above rsp — capture enough to
            // walk a deep call chain).
            let stack_lo = frame.rsp & !0xFFFu64;
            let stack_len: u64 = 0x4000;

            let phoff: u64 = 64;
            let note_off: u64 = phoff + 2 * 56; // 176
            let note_sz: u64 = 12 + 8 + 336; // Nhdr + "CORE\0\0\0\0" + prstatus = 356
            let load_off: u64 = note_off + note_sz; // 532

            // ── ELF header (ET_CORE, EM_X86_64) ──
            put_bytes(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            u16le(4);
            u16le(62);
            u32le(1);
            u64le(0);
            u64le(phoff);
            u64le(0);
            u32le(0);
            u16le(64);
            u16le(56);
            u16le(2);
            u16le(0);
            u16le(0);
            u16le(0);
            // ── Phdr PT_NOTE ──
            u32le(4);
            u32le(0);
            u64le(note_off);
            u64le(0);
            u64le(0);
            u64le(note_sz);
            u64le(0);
            u64le(0);
            // ── Phdr PT_LOAD (kernel stack) ──
            u32le(1);
            u32le(6);
            u64le(load_off);
            u64le(stack_lo);
            u64le(stack_lo);
            u64le(stack_len);
            u64le(stack_len);
            u64le(0x1000);
            // ── PT_NOTE: NT_PRSTATUS ──
            u32le(5);
            u32le(336);
            u32le(1);
            put_bytes(b"CORE\0\0\0\0");
            // prstatus head (112 bytes), pr_cursig (offset 12) = SIGILL(4)
            let mut head = [0u8; 112];
            head[12] = 4;
            put_bytes(&head);
            // pr_reg: 27 u64s in user_regs_struct order
            let regs: [u64; 27] = [
                frame.r15,
                frame.r14,
                frame.r13,
                frame.r12,
                frame.rbp,
                frame.rbx,
                frame.r11,
                frame.r10,
                frame.r9,
                frame.r8,
                frame.rax,
                frame.rcx,
                frame.rdx,
                frame.rsi,
                frame.rdi,
                frame.rax, // orig_rax
                frame.rip,
                frame.cs,
                frame.rflags,
                frame.rsp,
                frame.ss,
                0,
                0,
                0,
                0,
                0,
                0, // fs_base, gs_base, ds, es, fs, gs
            ];
            for r in regs {
                u64le(r);
            }
            u32le(0); // pr_fpvalid
            u32le(0); // pad
                      // ── PT_LOAD data: the kernel stack window ──
            let mut a = stack_lo;
            let end = stack_lo + stack_len;
            while a < end {
                let b = if a < stack_end {
                    core::ptr::read_volatile(a as *const u8)
                } else {
                    0
                };
                put(b);
                a += 1;
            }
        }
    }
}

fn vector_name(v: u64) -> &'static str {
    match v {
        0 => "#DE  divide-by-zero",
        1 => "#DB  debug",
        2 => "NMI",
        3 => "#BP  breakpoint",
        4 => "#OF  overflow",
        5 => "#BR  bound-range",
        6 => "#UD  invalid-opcode",
        7 => "#NM  device-not-available",
        8 => "#DF  double-fault",
        10 => "#TS  invalid-TSS",
        11 => "#NP  segment-not-present",
        12 => "#SS  stack-segment",
        13 => "#GP  general-protection",
        14 => "#PF  page-fault",
        16 => "#MF  x87-float",
        17 => "#AC  alignment-check",
        18 => "#MC  machine-check",
        19 => "#XM  SIMD-float",
        20 => "#VE  virtualisation",
        21 => "#CP  control-protection",
        _ => "reserved / unknown",
    }
}

unsafe extern "C" {
    /// Asm shim (`trap_entry.S`): runs `irq_dispatch_body(frame)` on this CPU's
    /// dedicated hardirq stack (`gs:[24]`), unless already nested on it
    /// (`gs:[32]`), in which case it runs on the current stack. Kernel GS must
    /// be live (it is — `common_trap` swapgs'd on user entry).
    fn run_irq_dispatch_on_stack(frame: *mut TrapFrame);
}

/// The external-interrupt dispatch body, run on the per-CPU hardirq stack by
/// [`run_irq_dispatch_on_stack`]. Contains `on_irq` (and thus the timer-wheel
/// drain + every device handler) + EOI, bracketed by the trap-handler-depth
/// marker. Kept OFF the interrupted task's kernel stack so a deep dispatch
/// cannot smash it (Linux runs hardirq + softirq handlers on the irq stack).
/// `frame` is accessed only through the pointer, so it stays valid on the
/// original (task) stack.
#[unsafe(no_mangle)]
extern "C" fn irq_dispatch_body(frame: *mut TrapFrame) {
    // SAFETY: `frame` is the live trap frame on the entry stack (shim contract).
    let frame = unsafe { &mut *frame };
    // The handlers allocate as the kernel or as the domain that each declared,
    // not as whatever they interrupted. Back in force before the reschedule
    // tail in `dispatch_trap`, which switches away with the task's own.
    let _routing = narf_arch::NeutralRouting::enter();
    // An interrupt on an idle CPU rejoins the RCU census before any handler
    // runs and leaves it again on return (Linux `rcu_irq_enter`/`_exit`).
    let _rcu = narf_rcu::IrqEntry::enter();
    narf_lib::context::enter_trap_handler();
    let user_state = interrupted_state(frame);
    narf_interrupts::with_interrupted_state(frame.rip, Some(&user_state), || {
        let tick_vector =
            narf_time::clockevent::TICK_VECTOR.load(core::sync::atomic::Ordering::Acquire);
        if frame.vector == 32 && (tick_vector == 0 || tick_vector == 32) {
            // Hard hrtimers (including perf software clocks) need the original
            // interrupted IP/CPL before expiry. Keep local timer service ahead
            // of the generic soft-mask check, on the hardirq stack.
            narf_interrupts::x86_64::apic::on_timer_tick();
        }
        narf_interrupts::on_irq(frame.vector as u8);
    });
    // SAFETY: APIC is initialised before interrupts are enabled.
    unsafe {
        narf_interrupts::eoi_vector(frame.vector as u8);
    }
    narf_lib::context::exit_trap_handler();
}

/// The register snapshot an interrupt handler may sample from `frame`
/// (perf's `PERF_SAMPLE_REGS_USER` order; see [`narf_interrupts::InterruptedUserState`]).
fn interrupted_state(frame: &TrapFrame) -> narf_interrupts::InterruptedUserState {
    let mut regs = [0; 34];
    regs[..20].copy_from_slice(&[
        frame.rax,
        frame.rbx,
        frame.rcx,
        frame.rdx,
        frame.rsi,
        frame.rdi,
        frame.rbp,
        frame.rsp,
        frame.rip,
        frame.rflags,
        frame.cs,
        frame.ss,
        frame.r8,
        frame.r9,
        frame.r10,
        frame.r11,
        frame.r12,
        frame.r13,
        frame.r14,
        frame.r15,
    ]);
    narf_interrupts::InterruptedUserState {
        user: frame.cs & 3 == 3,
        abi: 1, // PERF_SAMPLE_REGS_ABI_64
        ip: frame.rip,
        sp: frame.rsp,
        regs,
    }
}

/// `perf_sw_event` with the registers of `frame` and the address `addr`: run
/// `note`, which notes a software event, so that a sample of it has both.
fn note_fault_event(frame: &TrapFrame, addr: u64, note: impl FnOnce()) {
    if !narf_lib::perf::enabled() {
        return note();
    }
    let state = interrupted_state(frame);
    narf_interrupts::with_interrupted_state(frame.rip, Some(&state), || {
        narf_lib::perf::with_event_address(addr, note);
    });
}

/// Run `serve`, which resolves the page fault of `frame` at `addr` and may sleep,
/// so that the software events that count the fault have both.
fn serve_fault<R>(frame: &TrapFrame, addr: u64, serve: impl FnOnce() -> R) -> R {
    if !narf_lib::perf::enabled() {
        return serve();
    }
    let state = interrupted_state(frame);
    narf_userspace::perf_event::with_fault(&state, addr, serve)
}

/// Count a page fault of the running task that was healed without I/O.
fn account_minor_fault() {
    narf_lib::kstat::account_fault(narf_userspace::handlers::current_task_id(), false);
}

/// The address of the last page fault.
fn read_cr2() -> u64 {
    let cr2: u64;
    // SAFETY: reading CR2 at CPL 0 is always defined.
    unsafe {
        core::arch::asm!("mov {v}, cr2", v = out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    cr2
}

/// Rewrite `frame` so `iretq` resumes kernel code at `pc` on `sp` with
/// interrupts masked (the overflow test's task-retire continuation).
fn resume_kernel_at(frame: &mut TrapFrame, pc: u64, sp: u64) {
    frame.rip = pc;
    frame.rsp = sp;
    frame.cs = super::gdt::KCODE_SEL as u64;
    frame.ss = super::gdt::KDATA_SEL as u64;
    frame.rflags = 0x2;
}

/// #DF handler body for kernel-stack overflow. `true` when a kernel test's
/// expected overflow was retired and the frame now resumes elsewhere; a real
/// overflow panics inside `report`. `false` for an unrelated #DF.
#[cold]
#[inline(never)]
fn stack_overflow_on_double_fault(frame: &mut TrapFrame) -> bool {
    let cr2: u64;
    // SAFETY: reading CR2 at CPL=0 is always defined.
    unsafe {
        core::arch::asm!("mov {v}, cr2", v = out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    // CR2 is the guard address the escalating #PF faulted on; the saved rsp
    // (in the guard too, when the push itself faulted) is the fallback.
    let (fault, hit) = match narf_memory::kstack::guard_hit(cr2) {
        Some(hit) => (cr2, hit),
        None => match narf_memory::kstack::guard_hit(frame.rsp) {
            Some(hit) => (frame.rsp, hit),
            None => return false,
        },
    };
    match super::super::kstack_overflow::report(
        "double fault",
        hit,
        fault,
        frame.rip,
        frame.rsp,
        frame.rbp,
    ) {
        Some((pc, sp)) => {
            resume_kernel_at(frame, pc, sp);
            true
        }
        None => false,
    }
}

/// Arguments for [`page_fault_overflow_body`], passed across the stack switch.
struct PfOverflow {
    frame: *mut TrapFrame,
    cr2: u64,
    hit: narf_memory::kstack::GuardHit,
    resumed: bool,
}

extern "C" fn page_fault_overflow_body(arg: *mut PfOverflow) {
    // SAFETY: `arg` points at the caller's live `PfOverflow` (on the faulting
    // stack, which is mapped: the #PF frame was pushed there), and the caller
    // waits in `call_on_stack` for this to return.
    let a = unsafe { &mut *arg };
    // SAFETY: `a.frame` is the live trap frame of the #PF being handled.
    let frame = unsafe { &mut *a.frame };
    if let Some((pc, sp)) = super::super::kstack_overflow::report(
        "page fault",
        a.hit,
        a.cr2,
        frame.rip,
        frame.rsp,
        frame.rbp,
    ) {
        resume_kernel_at(frame, pc, sp);
        a.resumed = true;
    }
}

/// #PF on a kernel-stack guard: switch to this CPU's #DF IST stack and report
/// there. A #DF taken while this runs would reuse the same stack — acceptable
/// on a path that ends in panic; Linux accepts the same.
#[cold]
#[inline(never)]
fn stack_overflow_on_page_fault(
    frame: &mut TrapFrame,
    cr2: u64,
    hit: narf_memory::kstack::GuardHit,
) -> bool {
    let mut arg = PfOverflow {
        frame,
        cr2,
        hit,
        resumed: false,
    };
    let top = super::gdt::df_ist_top();
    // SAFETY: `top` is the 16-byte-aligned top of this CPU's #DF IST stack,
    // unused unless a #DF is in progress (it is not: this is #PF); the body is
    // an `extern "C" fn(*mut PfOverflow)` and `arg` outlives the call.
    unsafe {
        call_on_stack(
            &mut arg as *mut PfOverflow as *mut u8,
            page_fault_overflow_body as usize,
            top,
        )
    };
    arg.resumed
}

/// Call `f(arg)` with `rsp = top` and return to the original stack — a port of
/// Linux's `call_on_stack`.
///
/// # Safety
/// `top` must be the 16-byte-aligned top of a mapped stack nothing else uses
/// for the duration, and `f` an `extern "C" fn(*mut u8)`.
#[unsafe(naked)]
unsafe extern "C" fn call_on_stack(arg: *mut u8, f: usize, top: u64) {
    core::arch::naked_asm!(
        "push rbp",
        "mov rbp, rsp",
        "mov rsp, rdx",
        "call rsi",
        "mov rsp, rbp",
        "pop rbp",
        "ret",
    );
}

/// Test-only observation point for the trap-entry AC invariant (#1303).
///
/// `common_trap` must clear EFLAGS.AC before any Rust runs, so a trap
/// taken inside a STAC/CLAC user-access window (or from user code that
/// set AC via POPF) never lets the handler touch user pages with SMAP
/// enforcement off. The interrupted RFLAGS lives in the CPU-pushed
/// frame and `iretq` restores it, so only the *live* flags inside the
/// handler prove the entry sanitised anything — `frame.rflags` always
/// shows the interrupted AC set. This hook samples the live flags at
/// the top of `rust_trap_handler` while armed and records whether AC
/// was set.
///
/// Compiled only under `kernel-test`: production builds pay nothing
/// (no load, no branch) on the trap path.
#[cfg(feature = "kernel-test")]
static TRAP_ENTRY_AC_OBSERVE_ARMED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kernel-test")]
static TRAP_ENTRY_AC_OBSERVED_SET: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Sample the live EFLAGS.AC inside the trap handler when the #1303
/// observation is armed; one-shot (disarms after the first trap).
#[cfg(feature = "kernel-test")]
fn observe_trap_entry_ac() {
    use core::sync::atomic::Ordering;
    if TRAP_ENTRY_AC_OBSERVE_ARMED.swap(false, Ordering::Relaxed) {
        TRAP_ENTRY_AC_OBSERVED_SET.store(narf_arch::x86_64::smap::read_ac(), Ordering::Relaxed);
    }
}

/// Rust-side trap dispatch. Called from `common_trap` in `trap_entry.S`
/// with a mutable pointer to the `TrapFrame` on the trap stack.
///
/// Contract:
///   - A #DF or kernel #PF on a kernel-stack guard page is a stack overflow:
///     reported from the #DF IST stack (`kstack_overflow::report`), then panic.
///   - If a probe is armed (`narf_arch::x86_64::probe` globals), consume
///     it: record the vector, rewrite `frame.rip` to the probe's
///     recovery RIP, and return. The asm tail restores GPRs and
///     `iretq`s to the rewritten RIP.
///   - Otherwise print the frame and end in the panic sequence
///     (`narf_console::fatal_exception`), which does not return.
#[unsafe(no_mangle)]
pub extern "C" fn rust_trap_handler(frame: &mut TrapFrame) {
    #[cfg(feature = "kernel-test")]
    observe_trap_entry_ac();
    dispatch_trap(frame);
    if scheduler_user_return_allowed(frame.cs, frame.vector) {
        if frame.vector == 128 {
            // SAFETY: the int80 handler has completed on the task stack.
            unsafe { narf_scheduler::stackful::maybe_resched_syscall_exit() };
        }
        // SAFETY: dispatch dropped IRQ guards and returned to the task stack;
        // common_trap keeps IRQs masked until its atomic return to user mode.
        unsafe { narf_scheduler::stackful::finish_user_return() };
        // SAFETY: as above, before and after what perf has to do for the task,
        // which takes interrupts.
        while unsafe { narf_userspace::perf_event::finish_user_return() } {
            // SAFETY: as above.
            unsafe { narf_scheduler::stackful::finish_user_return() };
        }
    }
}

/// IST continuations must return on their exception stack without scheduling.
/// In particular, NMI handling is not an ordinary interrupt-exit boundary. A
/// #DB (vector 1) with a user CS is not one: `debug_trap` moved it to the
/// task's kernel stack.
const fn scheduler_user_return_allowed(cs: u64, vector: u64) -> bool {
    cs & 3 == 3 && !matches!(vector, 2 | 8 | 18 | 29)
}

/// A #DB taken at CPL0 (`exc_debug_kernel`), on this CPU's #DB IST stack: it
/// must not sleep, and nothing may raise another #DB until it returns.
///
/// It is a user task's data breakpoint, hit by the kernel's own access to the
/// watched user address (copy to or from user memory), or by user code just
/// before it entered the kernel. The breakpoint traps after the access
/// completes: note it in the task's virtual DR6 for its tracer, or count it for
/// the perf event that made it, and carry on at the interrupted instruction,
/// which may be the first of a kernel entry. The
/// kernel uses no #DB of its own, so one with another reason, or none, has
/// nothing to do.
fn debug_kernel(frame: &mut TrapFrame) {
    use core::sync::atomic::{AtomicBool, Ordering};
    use narf_arch::x86_64::debugreg::{self, DR_STEP, DR_TRAP_BITS};

    // `local_db_save`: DR7 back when it drops.
    let _db = debugreg::NmiGuard::enter();
    let _routing = narf_arch::NeutralRouting::enter();
    #[cfg(feature = "kernel-test")]
    super::debug_trap_tests::observe(frame);
    // SAFETY: CPL0, in the #DB handler of a kernel-mode trap.
    let dr6 = unsafe { debugreg::kernel_trap() };
    let (perf, bits) = debugreg::perf_hits(dr6);
    let dr6 = dr6 & !bits;
    if perf != 0 {
        let state = interrupted_state(frame);
        narf_interrupts::with_interrupted_state(frame.rip, Some(&state), || {
            narf_userspace::perf_event::on_kernel_breakpoints(perf);
        });
    }
    if dr6 & DR_TRAP_BITS != 0 {
        narf_scheduler::stackful::note_current_user_breakpoints(dr6 & DR_TRAP_BITS);
    }
    // No kernel code runs with TF set. Were it, it would trap here on every
    // instruction: clear it and say so once, as Linux does.
    if dr6 & DR_STEP != 0 {
        const TF: u64 = 1 << 8;
        static WARNED: AtomicBool = AtomicBool::new(false);
        frame.rflags &= !TF;
        if !WARNED.swap(true, Ordering::Relaxed) {
            let _ = writeln!(
                TrapWriter,
                "WARNING: single step in kernel mode at rip {:#x}",
                frame.rip
            );
        }
    }
}

fn dispatch_trap(frame: &mut TrapFrame) {
    // #DF arrives on its own IST stack. The usual cause of a kernel #DF is a
    // kernel stack overflow: the #PF on the guard page could not push its own
    // exception frame. Classify before anything reads the faulting stack
    // (Linux `exc_double_fault` -> `handle_stack_overflow`).
    if frame.vector == 8 && stack_overflow_on_double_fault(frame) {
        return;
    }
    // Software-interrupt syscall gate: `int 0x80` is the i386 system-call
    // ABI for every task, 32-bit or 64-bit (Linux `entry_INT80_compat` /
    // `do_int80_emulation`). eax is the `syscall_32.tbl` number; ebx, ecx,
    // edx, esi, edi, ebp are the arguments, zero-extended; the result goes
    // to rax and every other register is preserved.
    //
    // `compat32::dispatch` runs seccomp (AUDIT_ARCH_I386), the call and the
    // signal delivery for this return. Raw handlers can still
    // `redirect_to_kernel` (legacy exit landing): common_trap's exit swapgs
    // is gated on the (possibly rewritten) frame.cs.
    if frame.vector == 128 {
        // "Kernel does not use INT $0x80!" — Linux panics on a kernel-mode
        // one; nothing in NARF issues it either.
        if frame.cs & 3 != 3 {
            panic!(
                "int 0x80 from kernel mode at rip {:#x}: the i386 gate serves user tasks only",
                frame.rip
            );
        }
        // Linux `orig_ax = ax & GENMASK(31, 0)`: the i386 number, and what
        // eax is set back to if the call parks to be re-executed.
        let orig_eax = frame.rax & 0xFFFF_FFFF;
        let entry_rip = frame.rip;
        {
            let mut ctx = X86TrapContext::from_int80_ia32(frame);
            narf_userspace::compat32::dispatch(orig_eax as u32, &mut ctx);
        }
        // RESTART semantics (as `dispatch_syscall` for the 64-bit gate): a
        // handler that parked rewound RIP onto `int 0x80` (2 bytes, like
        // `syscall`) so the task re-issues it on resume; the re-issue must
        // see the number in eax, not whatever the park left there.
        if frame.rip == entry_rip.wrapping_sub(2) {
            frame.rax = orig_eax;
        }
        return;
    }

    // NMI (vector 2). Dispatch through the lock-free NMI handler
    // chain (perf, watchdog, crash-trigger consumers register
    // there). Return without falling through to the exception /
    // panic path — unhandled NMIs should be diagnostic, not fatal.
    // The NMI hardware contract is: edge-only, IF=0 throughout.
    if frame.vector == 2 {
        // DR7 clear while this NMI runs, if this CPU has a user task's
        // breakpoints armed (`local_db_save`): a watched user address an NMI
        // handler reads (a perf sample's user stack) would raise a #DB whose
        // IRET unmasks NMIs on this NMI's stack. Put back when it drops.
        let _db = narf_arch::x86_64::debugreg::NmiGuard::enter();
        // As for an interrupt. The NMI may have come between the two halves of
        // a change to this CPU's routing: it is put back exactly as found.
        let _routing = narf_arch::NeutralRouting::enter();
        #[cfg(feature = "instruction-quantum")]
        let _nmi_account =
            narf_scheduler::interrupt_account_enter(narf_scheduler::InterruptKind::Nmi);
        // Stall-watchdog stuck-CPU probe: record where this CPU was interrupted
        // so the reporter can print the spin site of a CPU wedged with IF=0
        // (whose trap-entry LAST_RIP never updates). Cheap; NMI context.
        #[cfg(feature = "stall-watchdog")]
        stall_wd::record_nmi(narf_lib::percpu::current_cpu(), frame.rip, frame.cs);
        // An NMI on an idle CPU rejoins the RCU census for its handlers (the
        // stall detector and crash dump run here) — Linux `rcu_nmi_enter`.
        let _rcu = narf_rcu::IrqEntry::enter();
        // The PMI is delivered here (LVT-PC in NMI mode): publish where the
        // NMI landed so a sample records it, as an IRQ dispatch does.
        let state = interrupted_state(frame);
        narf_interrupts::on_nmi_with_state(frame.rip, Some(&state));
        return;
    }

    // External IRQ path (vectors 32..=255). Dispatch through the
    // generic dispatch table (driver-registered IRQ wakers) and then
    // EOI. Vector 32 still hits the timer-tick counter directly so
    // boot-time stats remain stable; everything else lands in the
    // dispatch table where waiters are tracked.
    //
    // Bypasses the probe-catch path — probes are for catching CPU
    // *exceptions* (vectors 0..=31), not asynchronous IRQs.
    if frame.vector >= 32 {
        // Tick-source dispatch. The clockevent registry publishes
        // `TICK_VECTOR` when `select_primary` succeeds — that's
        // the IRQ vector the selected backend delivers on.
        // LAPIC: vector 32. HPET: dynamically-allocated, typically
        // ≥48. Both flow through `on_tick` which increments the
        // selected device's tick_count AND fires the wheel.
        //
        // Backward compat: if TICK_VECTOR is 0 (no backend
        // selected — degraded mode), still treat vector 32 as the
        // LAPIC tick on the assumption the legacy direct
        // start_timer path is in use.
        let tick_vector =
            narf_time::clockevent::TICK_VECTOR.load(core::sync::atomic::Ordering::Acquire);
        let is_tick = if tick_vector != 0 {
            frame.vector as u8 == tick_vector
        } else {
            frame.vector == 32
        };
        if is_tick {
            // Local timer expiry runs in irq_dispatch_body, after publishing
            // the interrupted registers and before the registered handlers.
            // Per-CPU perf counters: tag this tick by interrupted CPL.
            narf_lib::perf::tick((frame.cs & 3) != 3);
            // Scheduler-stall watchdog: record this CPU's RIP/CPL and, on a
            // global syscall-progress stall, dump per-CPU state once.
            #[cfg(feature = "stall-watchdog")]
            stall_wd::tick(frame.cs, frame.rip);
            #[cfg(feature = "perf-dump")]
            perf_dump::on_tick(frame.rip, frame.cs);
        }
        // Note: hrtimer expiry happens in the clockevent handlers below
        // context. fire_due drops Wakers, which deallocate via the
        // global Sleepable allocator — that's a panic in IRQ
        // context (IF=0). The wheel is advanced by:
        //   (a) the selected clockevent's ISR (LAPIC/HPET) via
        //       its own backend-specific tick handler, which calls
        //       clockevent::on_tick (safe — handlers are
        //       carefully written to avoid alloc), AND
        //   (b) run_until_empty's idle path's TSC-driven busy-
        //       poll, with IRQs enabled, where Waker drops are
        //       allowed to free.
        // Mark this CPU as inside a real trap-handler frame
        // around the on_irq + EOI window. `dispatch::on_irq` uses
        // this to gate "defer wake() vs wake-direct" — defer is
        // required from a real trap (Sleepable alloc would
        // panic), but synchronous on_irq calls from smoke tests
        // need direct wakes (the test driver doesn't run the
        // executor that drains the deferred queue).
        // Run the IRQ-dispatch body (on_irq + EOI — which contains the
        // timer-wheel drain and every device handler) on this CPU's
        // dedicated hardirq stack, NOT the interrupted task's own kernel
        // stack (Linux `call_on_irqstack`). `frame` is passed by pointer
        // and read through it regardless of which stack the body runs on.
        // The preempt/signal tail below stays on the task stack so a
        // `kernel_switch` continuation is never stranded on the shared
        // IRQ stack (Linux reschedules on the thread stack).
        let hardirq_account =
            narf_scheduler::interrupt_account_enter(narf_scheduler::InterruptKind::HardIrq);
        // SAFETY: kernel GS is live (common_trap swapgs'd on user entry), and
        // gs:[24]/gs:[32] name this CPU's initialized hardirq-stack bounds.
        unsafe {
            run_irq_dispatch_on_stack(frame as *mut TrapFrame);
        }
        // End accounting before the reschedule tail: try_preempt may switch to
        // the executor and not resume this trap continuation for an arbitrary
        // interval, which must not be billed as hard-IRQ residency.
        drop(hardirq_account);
        #[cfg(feature = "stall-watchdog")]
        if is_tick {
            stall_wd::stage(2);
        }
        if is_tick {
            // A tick from user mode is an RCU quiescent state. The handlers
            // have returned and nothing below has run yet, so no RCU reference
            // is held on this CPU; the preemption hooks may switch away.
            if (frame.cs & 3) == 3 {
                narf_scheduler::rcu_user_tick();
            }
            // The interrupted task's events are still on their counters here;
            // the preemption below may switch them out. It switches with the
            // task's own allocation routing, which the kernel's work before and
            // after it does not use.
            {
                let _routing = narf_arch::NeutralRouting::enter();
                narf_userspace::perf_event::on_timer_tick();
            }
            // Preemption hook for stackful kernel tasks. Runs AFTER
            // EOI so that yielding to the executor doesn't leave
            // the LAPIC's in-service bit set; subsequent timer
            // ticks can still fire while we're switched out.
            //
            // try_preempt may NOT return: if a stackful task is
            // CPU-bound past its slice, it calls kernel_switch to
            // the executor right here. When the executor later
            // switches back in, we resume just past the
            // kernel_switch call, return through this fn, and
            // common_trap's iretq restores the task at its pre-
            // trap RIP. The trap frame on the task's kernel stack
            // is left untouched throughout — that's the
            // persistence mechanism.
            //
            // SAFETY: TrapFrame layout matches narf-scheduler's
            // re-declared TrapFrame (asserted below).
            // SAFETY: Valid memory or trusted environment
            unsafe {
                #[cfg(feature = "stall-watchdog")]
                stall_wd::stage(3);
                narf_scheduler::stackful::try_preempt(frame);
                #[cfg(feature = "stall-watchdog")]
                stall_wd::stage(4);
            }
            let _routing = narf_arch::NeutralRouting::enter();
            // RT CPU limits also count ticks in a user syscall. Signal
            // delivery remains at the safe return-to-user boundary.
            narf_userspace::handlers::realtime_watchdog_tick();
            // (a) Raise the signals of the running task's ITIMER_VIRTUAL and
            // ITIMER_PROF, in whichever mode the tick found it: Linux
            // `update_process_times` -> `run_posix_cpu_timers`. The tick is
            // the only place that samples them, so a task that lives in
            // syscalls depends on the ones that land in CPL0. Done before the
            // delivery hook below so that a tick in user mode delivers on
            // this same return.
            narf_userspace::handlers::timer_tick_raise_due_signals();
            if (frame.cs & 3) == 3 {
                narf_userspace::handlers::numa_balance_tick();
            }
        }
        // Full Linux-style signal delivery on the timer-IRQ return to user.
        // Linux takes any pending, unblocked signal at EVERY kernel→user
        // return — including interrupt returns — so a task spinning in a
        // tight loop with no syscalls still receives signals (a fired
        // SIGALRM, a cross-task kill, SIGTERM/SIGKILL). This is the same
        // `default_signal_delivery` hook the int 0x80 + syscall-instruction
        // return paths run; SYSCALL_NUM_NONE because the interrupted
        // instruction isn't a syscall (no SA_RESTART rewind). Now that the
        // deferred-handled-signal model is gone (signal_smoke uses
        // sigsuspend) this can be the full hook, not the old eager/fatal
        // subset. Self-gates on returning_to_user (CS RPL=3) internally;
        // IRQ vectors run on RSP0 (not an IST) so a default-action
        // terminate that longjmps to the executor is on the same stack as
        // the syscall path's.
        if (frame.cs & 3) == 3 {
            let mut ctx = X86TrapContext::from_int80(frame);
            if let Some(hook) = narf_userspace::handlers::signal_delivery_hook() {
                hook(&mut ctx, narf_userspace::handlers::SYSCALL_NUM_NONE);
            }
        }
        // (b) Preemptive time-slice. On a timer tick that interrupted user
        // mode, hand the running task back to the cooperative executor so
        // a CPU-bound task can't monopolize the CPU and starve siblings
        // (and their self-driven sleep deadlines). Gated on is_tick so
        // only the scheduler tick slices (not every device IRQ), and on
        // CPL=3 so a task interrupted mid-syscall (CPL=0) is never yanked.
        // Runs AFTER signal delivery so a pending/just-raised signal is
        // taken before we yield. timer_preempt_user_task does what
        // sys_yield does — it longjmps to the executor and does NOT return
        // when it preempts; the task resumes later via
        // enter_user_mode_resume. It's a no-op (returns) when no polling
        // executor is wired (kernel-test contexts).
        if (is_tick || narf_scheduler::stackful::realtime_irq_pending()) && (frame.cs & 3) == 3 {
            if narf_scheduler::stackful::user_own_stack_enabled() {
                // Per-task-own-stack model: the user task ran on its own kernel
                // stack, so this timer trap's frame is on that stack — preempt
                // with a clean kernel_switch (no longjmp). On resume, the asm
                // tail below pops GPRs + iretq's the (signal-adjusted) frame
                // back to the interrupted user instruction.
                // SAFETY: TrapFrame layout matches narf-scheduler's mirror
                // (asserted in stackful.rs); `frame` is the live trap frame.
                unsafe {
                    narf_scheduler::stackful::try_preempt_user(frame);
                }
            } else {
                let mut ctx = X86TrapContext::from_int80(frame);
                narf_userspace::handlers::timer_preempt_user_task(&mut ctx);
            }
        }
        // (c) The freezer's exit-to-user freeze point. A task the freezer
        // finds running in user mode parks here at its next tick, from the
        // state the own-stack preemption above switches from (own kernel
        // stack, after EOI and accounting). A no-op outside a freeze.
        if is_tick && (frame.cs & 3) == 3 {
            narf_userspace::handlers::freeze_on_user_tick();
        }
        return;
    }

    // #MC (vector 18, its own IST stack): Linux `do_machine_check`. Returns
    // when the error is contained, panics when it is not; never reaches the
    // probe / signal paths below (`super::mce`). After the IRQ path, so an
    // interrupt pays nothing for it.
    if frame.vector == 18 {
        let _routing = narf_arch::NeutralRouting::enter();
        super::mce::machine_check(frame);
        return;
    }

    // #DB in kernel mode, on the #DB IST stack.
    if frame.vector == 1 && (frame.cs & 3) == 0 {
        debug_kernel(frame);
        return;
    }

    // Deferred FP/SIMD restore. The scheduler saves every live image before a
    // task can migrate, then sets CR0.TS instead of restoring eagerly. The
    // first x87/MMX/SSE/AVX instruction in the next user slice arrives here;
    // restore the current task's image and retry the faulting instruction.
    // Kernel-mode #NM remains fatal: the kernel target is soft-float and an
    // unexpected SIMD use must not be attributed to a user task.
    if frame.vector == 7
        && (frame.cs & 3) == 3
        && narf_scheduler::stackful::handle_user_fpu_unavailable()
    {
        return;
    }

    // EFI runtime firmware faults (Linux `efi_crash_gracefully_on_page_fault`).
    // A #PF/#GP raised by firmware code inside a guarded runtime call
    // aborts that call: resume the guarded-call trampoline's recovery
    // label on its saved stack, which returns EFI_ABORTED and leaves the
    // runtime disabled. This runs BEFORE the kernel-mode demand-paging /
    // COW paths below: firmware only ever receives kernel buffers, so a
    // firmware fault on a user-half address is a firmware bug (a stale
    // physical pointer), and servicing it would allocate or COW-split
    // pages in the calling task's address space on firmware's behalf.
    // Linux avoids the same hazard by running calls on `efi_mm`. Only
    // kernel-mode faults whose RIP is firmware code qualify while a
    // guarded call is in flight (`efi_runtime::guard::recover`); every
    // other trap pays one compare.
    if (frame.cs & 3) == 0 && (frame.vector == 13 || frame.vector == 14) {
        let fault_addr = if frame.vector == 14 {
            let cr2: u64;
            // SAFETY: reading CR2 at CPL=0 is always defined.
            unsafe {
                core::arch::asm!("mov {v}, cr2", v = out(reg) cr2,
                    options(nomem, nostack, preserves_flags));
            }
            cr2
        } else {
            0
        };
        if let Some((rip, rsp)) =
            crate::efi_runtime::recover_firmware_fault(frame.vector, frame.rip, fault_addr)
        {
            frame.rip = rip;
            frame.rsp = rsp;
            return;
        }
    }

    // COW write-fault recovery (user-mode only). When a fork()'d
    // process writes a shared, write-protected page for the first
    // time, #PF lands here with the present + write + user bits
    // set in the error code. We resolve via the active user AS:
    //   - cow_split_on_write allocates a private frame, memcpys
    //     the shared bytes, dec_refs the old frame, restores
    //     WRITE on the region.
    //   - remap_page rewrites the live PTE so the next user-mode
    //     instruction succeeds.
    // On any failure we fall through to the panic path so the
    // existing diagnostic still fires on genuine bugs.
    //
    // `file_fault_bus`: the demand fault hit a mapped file page the file
    // refused (`VM_FAULT_SIGBUS` — past EOF, out of space, I/O error). The
    // address IS mapped, so this is SIGBUS/BUS_ADRERR for the user, not
    // SIGSEGV, and never a stack-growth candidate.
    let mut file_fault_bus = false;
    // The protection key that the access violated.
    let mut refusing_key = None;
    if frame.vector == 14 {
        // Count the fault for the faulting task: the per-CPU total moves
        // here (every #PF, kernel or user — the existing shape), and any
        // task-bound page-faults event tracking the task is attributed
        // through the hook. MIN/MAJ are counted at the resolution site,
        // once the fault is known to have healed.
        // `do_user_addr_fault`: "perf_sw_event(PERF_COUNT_SW_PAGE_FAULTS, 1,
        // regs, address)".
        note_fault_event(frame, read_cr2(), || {
            narf_lib::perf::note_sw_event(
                narf_userspace::handlers::current_task_id(),
                narf_lib::perf::SW_PAGE_FAULTS,
            );
        });
        // PF error code (Intel SDM Vol. 3 §4.7):
        //   bit 0 (P): set if fault was a present-page violation
        //   bit 1 (W): set if write
        //   bit 2 (U): set if CPL=3
        const PF_P: u64 = 1 << 0;
        const PF_W: u64 = 1 << 1;
        #[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
        const PF_U: u64 = 1 << 2;
        let ec = frame.error_code;
        let cr2: u64;
        // SAFETY: reading CR2 at CPL=0 is always defined.
        unsafe {
            core::arch::asm!("mov {v}, cr2", v = out(reg) cr2,
                options(nostack, preserves_flags));
        }
        // Canonical lower-half (user) addresses: bit 47 clear.
        // 0x0000_8000_0000_0000 is the first non-canonical lower
        // address; anything strictly below is in the user half.
        let cr2_in_user_half = cr2 < 0x0000_8000_0000_0000;
        let from_user = (frame.cs & 3) == 3;

        // A kernel fault on a kernel-stack guard page is an overflow. Report it
        // from the #DF IST stack before anything below spends more of what is
        // left (Linux `page_fault_oops`'s VMAP_STACK branch).
        if !from_user && narf_memory::kstack::area_contains(cr2) {
            if let Some(hit) = narf_memory::kstack::guard_hit(cr2) {
                if stack_overflow_on_page_fault(frame, cr2, hit) {
                    return;
                }
            }
        }
        // The kernel took this fault, on a user page that a copy touched. What
        // the address space needs to serve it (page tables, regions, a file's
        // pages) is not the memory of the domain that copied. The service can
        // sleep: the routing goes with the task. Not for a fault from user mode,
        // where no scope is open and some paths below do not return.
        let _routing = (!from_user).then(narf_arch::NeutralRouting::enter);
        // `trace_page_fault_entries`. Not on a stack that has run out.
        if from_user {
            narf_lib::tracepoint::page_fault_user(cr2, frame.rip, ec);
        } else {
            narf_lib::tracepoint::page_fault_kernel(cr2, frame.rip, ec);
        }

        // DIAG (stall-watchdog): detect a fault LOOP — the same CPU faulting on
        // the same (rip, cr2) repeatedly means the fault handler "resolves" it
        // but the retry re-faults (e.g. a stack-grow that installs a page the
        // faulting store still can't use). Distinguishes a stuck worker from an
        // intermittent stall. Per-CPU; logged once per threshold crossing.
        #[cfg(feature = "stall-watchdog")]
        if from_user {
            use core::sync::atomic::{AtomicU64, Ordering};
            const NC: usize = narf_lib::percpu::MAX_CPUS;
            static LAST_RIP: [AtomicU64; NC] = [const { AtomicU64::new(0) }; NC];
            static LAST_CR2: [AtomicU64; NC] = [const { AtomicU64::new(0) }; NC];
            static COUNT: [AtomicU64; NC] = [const { AtomicU64::new(0) }; NC];
            let c = narf_lib::percpu::current_cpu();
            if c < NC {
                let same = LAST_RIP[c].load(Ordering::Relaxed) == frame.rip
                    && LAST_CR2[c].load(Ordering::Relaxed) == cr2;
                if same {
                    let n = COUNT[c].fetch_add(1, Ordering::Relaxed) + 1;
                    if n == 50_000 {
                        let _ = writeln!(
                            TrapWriter,
                            "FAULTLOOP cpu={c} rip={:#x} cr2={cr2:#x} ec={:#x} — {n} consecutive same-page user faults (handler resolves but retry re-faults)",
                            frame.rip, frame.error_code
                        );
                    }
                } else {
                    LAST_RIP[c].store(frame.rip, Ordering::Relaxed);
                    LAST_CR2[c].store(cr2, Ordering::Relaxed);
                    COUNT[c].store(0, Ordering::Relaxed);
                }
            }
        }

        // Linux `fatal_signal_pending()` at fault entry: a task that
        // already has SIGKILL queued (the OOM killer, or a plain
        // kill(2), followed by async reaping of its anonymous frames)
        // gets no further fault service. Servicing would hand the
        // condemned task fresh zero pages over its reaped state and let
        // it keep executing on wiped data until it dies of a #GP —
        // which stress-ng then misreports as an "unexpected SIGSEGV"
        // worker failure instead of a tolerated OOM kill. Delivering
        // the fatal signal here is Linux's `VM_FAULT_SIGKILL`: the
        // default action terminates via the executor longjmp and never
        // returns. If an exotic hook state does return, fall through to
        // normal fault service so the task cannot spin undeliverable.
        if from_user && narf_userspace::handlers::current_task_fatal_signal_pending() {
            let mut ctx = X86TrapContext::from_int80(frame);
            if let Some(hook) = narf_userspace::handlers::signal_delivery_hook() {
                hook(&mut ctx, narf_userspace::handlers::SYSCALL_NUM_NONE);
            }
        }

        // Linux `access_error`: a protection key is looked at before
        // anything is mapped for the access. The register is still the
        // interrupted program's.
        const PF_I: u64 = 1 << 4;
        if cr2_in_user_half && ec & PF_I == 0 && narf_arch::x86_64::pku::enabled() {
            // SAFETY: CPL0, and CR4.PKE is set.
            let pkru = unsafe { narf_arch::x86_64::pku::read() };
            refusing_key = narf_userspace::active_user_as().and_then(|aspace| {
                aspace.refusing_key(narf_memory::VirtAddr::new(cr2), ec & PF_W != 0, pkru)
            });
        }

        // Demand paging: P=0 means the page wasn't mapped at fault
        // time. Two cases get serviced through the active user AS's
        // lazy region table:
        //   (a) CPL=3 fault on any vaddr — `mmap`'s deferred-alloc
        //       path: the syscall installs `phys[i] == 0` and the
        //       first user touch lands here.
        //   (b) CPL=0 fault on a USER vaddr — the kernel writing
        //       through to a user buffer that hasn't been touched
        //       yet (e.g. a syscall handler reading/writing a
        //       caller-supplied buffer that came from a fresh mmap
        //       grow). Same backing path; the supervisor bit on the
        //       error code just means we got there from kernel mode.
        // Falls through to stack-grow / COW / panic on any error so
        // the existing diagnostic still fires for genuine bugs.
        let p_clear = (ec & PF_P) == 0;
        if refusing_key.is_none() && p_clear && (from_user || cr2_in_user_half) {
            if from_user && narf_userspace::handlers::handle_numa_hint_fault(cr2) {
                // A NUMA hinting fault heals without I/O: a minor fault.
                note_fault_event(frame, cr2, account_minor_fault);
                return;
            }
            if let Some(as_arc) = narf_userspace::active_user_as() {
                let v = narf_memory::VirtAddr::new(cr2);
                // A guarded kernel uaccess owns a per-CPU recovery slot (and
                // has SMAP's AC window open). The heal can park the task, on
                // the read of a file-backed page (`mapped_file::demand_frame`)
                // or on reclaim, and the task can come back on another CPU.
                // The recovery travels with the task across that heal: left on this CPU it would strand — the copy's next
                // fault (the write-protect fault once a read-only page is in)
                // finds nothing armed on the new CPU and panics, and this
                // CPU's next task could consume a recovery into our stack.
                let suspended = narf_arch::x86_64::smap::suspend_guarded_copy();
                let r = serve_fault(frame, cr2, || {
                    crate::bare::reclaim_wait::demand_page(&as_arc, v, from_user)
                });
                if let Some(s) = suspended {
                    narf_arch::x86_64::smap::resume_guarded_copy(s);
                }
                if r.is_ok() {
                    return;
                }
                // SIGKILL may have arrived while `demand_page` was parked on
                // reclaim. Its scheduler kick is deliberately enough to end
                // that wait; honour the pending fatal signal before this failed
                // allocation is misclassified as a fresh synchronous SIGSEGV.
                //
                // The default action exits the task on this stack and never
                // returns, so no destructor of a local here runs: release the
                // address-space reference first. Holding it across the exit
                // leaked one strong `Arc` per task killed in a fault — its
                // whole address space outlived it (a kill storm's ~14 page
                // tables and the pages of every such child). Should the hook
                // return, take a fresh reference for the stack-grow attempt.
                let refused = from_user && crate::bare::reclaim_wait::refused_for_now(r);
                let as_arc = if refused
                    || (from_user && narf_userspace::handlers::current_task_fatal_signal_pending())
                {
                    drop(as_arc);
                    let mut ctx = X86TrapContext::from_int80(frame);
                    if let Some(hook) = narf_userspace::handlers::signal_delivery_hook() {
                        hook(&mut ctx, narf_userspace::handlers::SYSCALL_NUM_NONE);
                    }
                    if refused {
                        return;
                    }
                    narf_userspace::active_user_as()
                } else {
                    Some(as_arc)
                };
                file_fault_bus = r == Err(narf_memory::AddressSpaceError::Bus);
                // A guard marker is a final SIGSEGV, never a stack grow.
                let guard_fault = r == Err(narf_memory::AddressSpaceError::GuardPage);
                // Demand-alloc surfaced Unmapped: vaddr might land in or just
                // below a STACK_GUARD region. try_grow_stack expands lazy stack
                // metadata through the fault, moves the guard below it, and
                // demand-backs the exact faulting page; on success the
                // instruction retries. POSIX.1-2017 §2.2.2 — stack
                // auto-extension is implementation-defined.
                //
                // Also grow on a CPL=0 (supervisor) fault when cr2 is
                // in the user half: `deliver_signal` writes the signal
                // frame onto the user stack from kernel mode, and a
                // large frame (rt_sigframe ≈ a few hundred bytes) below
                // a near-page-boundary RSP lands in the guard page — a
                // not-present write fault with U=0. Without this the
                // kernel-mode write panics instead of growing the stack
                // (hit by stress-ng under heavy SMP churn, where signals
                // are delivered far more often near a stack boundary).
                // try_grow_stack requires a nearby real STACK_GUARD region, so
                // a non-stack user vaddr still reaches the SEGV/panic surface.
                if let Some(as_arc) = as_arc
                    .filter(|_| !file_fault_bus && !guard_fault && (from_user || cr2_in_user_half))
                {
                    // SAFETY: same identity-map argument.
                    let grown = unsafe {
                        as_arc.try_grow_stack_with_limits(
                            v,
                            narf_userspace::handlers::current_stack_growth_limits,
                        )
                    };
                    // The stack grew but there is no memory for the page. The
                    // retried access faults on it as on any other and waits.
                    if matches!(
                        grown,
                        Err(narf_memory::AddressSpaceError::ReclaimPressure(_))
                    ) {
                        return;
                    }
                    if grown.is_ok() {
                        // Stack growth heals without I/O: a minor fault.
                        note_fault_event(frame, cr2, account_minor_fault);
                        return;
                    }
                }
            }
        }
        // COW write-fault recovery: P+W on a present-RO user page.
        // The U/S bit distinguishes user-mode vs supervisor-mode
        // writes — both need recovery. User-mode writes happen when
        // the user task itself stores into a CoW-shared page;
        // supervisor-mode writes happen when the kernel is acting on
        // behalf of a user task (deliver_signal pushing a frame onto
        // the user stack, copy_to_user, etc.). We require cr2 to lie
        // in the user canonical-low half so the kernel can't
        // accidentally COW-resolve a fault on its own pages.
        const USER_CANONICAL_END: u64 = 0x0000_8000_0000_0000;
        let cr2_is_user = cr2 < USER_CANONICAL_END;
        if refusing_key.is_none() && (ec & (PF_P | PF_W)) == (PF_P | PF_W) && cr2_is_user {
            if let Some(as_arc) = narf_userspace::active_user_as() {
                let v = narf_memory::VirtAddr::new(cr2);
                // The split can wait for memory on the nodes of the mapping's
                // policy, so a guarded copy's recovery is lifted off this CPU,
                // as for `demand_page` above.
                let suspended = narf_arch::x86_64::smap::suspend_guarded_copy();
                let split = crate::bare::reclaim_wait::split_shared_page(&as_arc, v, from_user);
                if let Some(s) = suspended {
                    narf_arch::x86_64::smap::resume_guarded_copy(s);
                }
                if from_user && crate::bare::reclaim_wait::refused_for_now(split) {
                    // As for a demand fault: signals first, then the store again.
                    drop(as_arc);
                    let mut ctx = X86TrapContext::from_int80(frame);
                    if let Some(hook) = narf_userspace::handlers::signal_delivery_hook() {
                        hook(&mut ctx, narf_userspace::handlers::SYSCALL_NUM_NONE);
                    }
                    return;
                }
                // The file refused the store (`page_mkwrite`).
                file_fault_bus |= split == Err(narf_memory::AddressSpaceError::Bus);
                if split.is_ok() {
                    // SAFETY: same identity-map argument; the
                    // region was just touched by cow_split_on_write
                    // so it definitely exists.
                    // SAFETY: Valid memory or trusted environment
                    let remapped = unsafe { as_arc.remap_page(v) };
                    // Reclaim can take the page between this fault and the
                    // remap. Its leaf is then a swap entry: the retried
                    // access faults again and pages it back in. A page of a
                    // shared file can leave the mapping, or the mapping can go,
                    // which the retried access finds out.
                    if matches!(
                        remapped,
                        Err(narf_memory::AddressSpaceError::InSwap
                            | narf_memory::AddressSpaceError::Unmapped)
                    ) {
                        return;
                    }
                    if remapped.is_ok() {
                        // A COW split heals without I/O: a minor fault.
                        note_fault_event(frame, cr2, account_minor_fault);
                        if from_user {
                            drop(as_arc);
                            crate::bare::reclaim_wait::throttle_over_high();
                        }
                        return;
                    }
                }
            }
        }
    }

    // Synchronous-signal delivery for user-mode CPU exceptions.
    // Runs AFTER demand-paging / stack-grow / COW so a legitimate
    // fault that has a normal recovery path doesn't get stolen by
    // an installed SIGSEGV handler. Only genuine user crashes —
    // dereferencing NULL, writing to a non-mapped page, divide by
    // zero — reach this. Strict CS RPL == 3 gate keeps kernel-mode
    // exceptions on the existing probe-catch / panic path.
    //
    // The hook returns true when it rewrote the trap frame to land
    // at a user signal handler — fall through to the asm tail's
    // iretq, which carries the rewritten RIP back to user mode where
    // the handler runs. Returning false means the vector has no signal
    // of its own.
    if (frame.cs & 3) == 3 {
        // An alignment-check fault (#AC, vector 17) is a real fault for the
        // task whether or not a signal handler is installed: count it here,
        // before delivery is decided below.
        if frame.vector == 17 {
            note_fault_event(frame, 0, || {
                narf_lib::perf::note_sw_event(
                    narf_userspace::handlers::current_task_id(),
                    narf_lib::perf::SW_ALIGNMENT_FAULTS,
                );
            });
        }
        if let Some(hook) = narf_userspace::sync_signal_hook() {
            let vector = frame.vector;
            // Wave-58: forward the faulting address. #PF → CR2;
            // RIP-flavoured vectors (#UD/#DE/#OF/#BP/#AC/#GP) → trapping RIP.
            let addr = if vector == 14 {
                let cr2: u64;
                // SAFETY: reading CR2 at CPL=0 is always defined.
                unsafe {
                    core::arch::asm!("mov {v}, cr2", v = out(reg) cr2,
                        options(nostack, preserves_flags));
                }
                cr2
            } else {
                frame.rip
            };
            // DIAG (stall-watchdog): a user #PF reached the SIGSEGV surface —
            // demand-paging/stack-grow/COW all declined it. Dump the region
            // table's view of the faulting address so an unresolved anon fault
            // (the stress-ng malloc page_touch SIGSEGV) is classified: NO REGION
            // (region-table miss), phys[off]=0 (should have demand-allocated —
            // backing path bug), off past phys_len (structural region bug), or a
            // non-zero phys (PTE-install/flush bug).
            // Fire for EVERY exception vector that reaches user SIGSEGV/-signal
            // delivery (not just #PF): the intermittent stress-ng malloc SIGSEGV
            // did NOT trip the vector-14 view, so log the vector to see whether
            // it is a #GP(13)/#UD(6)/etc. — pointing at signal-frame corruption
            // rather than a demand-paging miss. Region view only for #PF.
            #[cfg(feature = "stall-watchdog")]
            {
                static SEGV_DIAG: core::sync::atomic::AtomicU64 =
                    core::sync::atomic::AtomicU64::new(0);
                if SEGV_DIAG.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 40 {
                    let desc = if vector == 14 {
                        narf_userspace::active_user_as().and_then(|as_arc| {
                            as_arc.lookup(narf_memory::VirtAddr::new(addr)).map(|r| {
                                let off = (addr - r.base.as_u64()) / 4096;
                                let phys = r
                                    .phys
                                    .get(off as usize)
                                    .map(|p| p.raw())
                                    .unwrap_or(u64::MAX);
                                (r.base.as_u64(), r.len, r.perms.0, off, r.phys.len(), phys)
                            })
                        })
                    } else {
                        None
                    };
                    match desc {
                        Some((base, len, perms, off, nphys, phys)) => {
                            let _ = writeln!(
                                TrapWriter,
                                "USERSEGV-DIAG vec={vector} addr={addr:#x} rip={:#x} ec={:#x} region base={base:#x} len={len:#x} perms={perms:#x} page_off={off} phys_len={nphys} phys_off={phys:#x}",
                                frame.rip, frame.error_code
                            );
                        }
                        None => {
                            let _ = writeln!(
                                TrapWriter,
                                "USERSEGV-DIAG vec={vector} addr={addr:#x} rip={:#x} ec={:#x}{}",
                                frame.rip,
                                frame.error_code,
                                if vector == 14 { " NO-REGION" } else { "" }
                            );
                        }
                    }
                }
            }
            let info = narf_userspace::SyncFaultInfo {
                addr,
                bus: vector == 14 && file_fault_bus,
                pkey: refusing_key,
            };
            let mut ctx = X86TrapContext::from_int80(frame);
            if hook(&mut ctx, vector, info) {
                return;
            }
            // What a program does never stops the machine. The exceptions
            // without a signal of their own, which no program of a CPU set
            // up as this one is can raise, are a SIGSEGV. Not a #DF or #VC:
            // they are the kernel's failure, on an IST stack, where a
            // signal's delivery must not sleep.
            if !matches!(vector, 8 | 29)
                && hook(&mut ctx, 13, narf_userspace::SyncFaultInfo::default())
            {
                return;
            }
        }
    }

    // BPF extable. A JIT-compiled probe load may fault by design — that is
    // what makes `task->mm->owner` safe to write without a null check on
    // every hop — and the recovery is Linux's `ex_handler_bpf`
    // (`bpf_jit_comp.c:1479`): zero the destination register, resume at the
    // fixup address.
    //
    // Placement is load-bearing in both directions:
    //
    //   * AFTER every legitimate recovery surface (demand paging, stack grow,
    //     COW split, and the CPL=3 synchronous-signal hook). A BPF program
    //     touching a demand-paged user buffer must get the *page* recovery,
    //     not have its access silently zeroed.
    //   * BEFORE `probe::consume` and `diag::note_pf`. `consume` is a
    //     single-shot armed latch; a BPF fault must not consume someone
    //     else's armed recovery. `note_pf` is first-fault-wins, and a fault
    //     we successfully recover from must not poison the latch that names
    //     the fault which actually killed the kernel.
    //
    // Kernel-mode only: the BPF windows are kernel-only at every level of the
    // page-table walk, so a CPL=3 fault can never be in BPF text, and gating
    // on CS keeps the invariant local and cheap.
    if (frame.cs & 3) == 0 {
        if let Some(rec) = narf_memory::bpf_extable::try_recover(frame.rip) {
            // One fixup label per program rather than a stub per fault site:
            // the destination register is zeroed by mutating the saved GPR in
            // this trap frame, so the JIT never has to emit recovery code.
            if !rec.zero_reg.is_none() {
                zero_trap_frame_gpr(frame, rec.zero_reg.0);
            }
            frame.rip = rec.resume_pc;
            return;
        }
    }

    // Domain-enforcement fault containment (#4011 S2). A module inside
    // its domain that touched another domain's memory — PF_PK under
    // PKS, a private/confined slot refusal under PCID — resumes at
    // the entry trampoline, which quarantines the module, instead of
    // panicking the kernel. Placement mirrors the BPF extable above:
    // after every legitimate recovery surface (demand paging, COW,
    // user signal, BPF fixup) and before `probe::consume`, whose
    // single-shot latch a contained fault must not consume. The
    // classifier and the armed-entry match (owner task, open domain,
    // RIP inside the module image) are the gate; everything else
    // falls through unchanged.
    if (frame.cs & 3) == 0 && frame.vector == 14 {
        let cr2: u64;
        // SAFETY: reading CR2 at CPL=0 is always defined.
        unsafe {
            core::arch::asm!("mov {v}, cr2", v = out(reg) cr2,
                options(nostack, preserves_flags));
        }
        let owner = narf_scheduler::current_task_id().raw();
        if let Some((rip, rsp)) = narf_arch::x86_64::domain_fault::recover(
            owner,
            narf_arch::current_domain_byte(),
            frame.rip,
            frame.error_code,
            cr2,
        ) {
            frame.rip = rip;
            frame.rsp = rsp;
            return;
        }
    }

    // Recoverable-probe path. `consume` is atomic: a second fault
    // inside the handler can't double-claim the recovery.
    let recovery = narf_arch::x86_64::probe::consume(frame.vector as u32, frame.error_code);
    if recovery != 0 {
        frame.rip = recovery;
        return;
    }

    // Status-panel diag: capture the UNRECOVERED #PF's CR2/RIP into
    // the diag latch. By placing the call after every recovery
    // surface (demand-paging, stack-grow, COW split, probe-catch)
    // and before the panic block, the diag latch holds the
    // earliest fault that actually killed the kernel — exactly
    // what the operator wants to read off the status panel on a
    // bare-metal boot that dies in #PF. First-fault-wins inside
    // diag::note_pf means cascading panics don't overwrite.
    if frame.vector == 14 {
        let cr2: u64;
        // SAFETY: reading CR2 at CPL=0 is always defined.
        unsafe {
            core::arch::asm!("mov {v}, cr2", v = out(reg) cr2,
                options(nostack, preserves_flags));
        }
        narf_memory::diag::note_pf(cr2, frame.rip);
    }

    // Lock-free TrapWriter: the original faulting code may already
    // hold `CONSOLE.lock` (e.g. it faulted mid-`write_str`); a
    // blocking re-acquire from inside the trap handler would
    // deadlock against itself, which is why every line past the
    // first one used to vanish.
    narf_console::begin_fatal_report();
    let _ = writeln!(TrapWriter, "\n*** CPU EXCEPTION ***");
    let _ = writeln!(
        TrapWriter,
        "  vector: {:3} — {}",
        frame.vector,
        vector_name(frame.vector)
    );
    // The KASLR offset the boot log no longer carries, so the slid addresses
    // below can be symbolised. Two atomic loads; fatal path only.
    let _ = writeln!(
        TrapWriter,
        "  {}",
        narf_memory::kaslr::KernelOffset::current()
    );
    let _ = writeln!(TrapWriter, "  error:  {:#018x}", frame.error_code);
    if frame.vector == 14 {
        // #PF: CR2 holds the faulting linear address.
        let cr2: u64;
        // SAFETY: reading CR2 at CPL=0 is always defined.
        unsafe {
            core::arch::asm!("mov {v}, cr2", v = out(reg) cr2,
            options(nostack, preserves_flags));
        }
        let _ = writeln!(TrapWriter, "  cr2:    {:#018x}", cr2);
        if cr2 >> 63 != 0 {
            use narf_memory::x86_64::paging::{PageTable, PtFlags, WalkIndices};
            let indices = WalkIndices::from_virt(narf_memory::VirtAddr::new(cr2));
            // SAFETY: the fatal exception handler runs at CPL0.
            let mut table = unsafe { narf_memory::x86_64::paging::read_cr3() };
            for index in [indices.pml4, indices.pdpt, indices.pd, indices.pt] {
                // SAFETY: fatal-path read of the active kernel page-table walk;
                // stop at an absent entry or large leaf before dereferencing.
                let entry = unsafe { (&*table.kernel_ptr::<PageTable>()).entries[index] };
                let _ = writeln!(TrapWriter, "  fault-pte: {:#018x}", entry.raw());
                if !entry.is_present() || entry.flags().contains(PtFlags::HUGE_PAGE) {
                    break;
                }
                table = entry.addr();
            }
        }
    }
    {
        let cr3: u64;
        // SAFETY: reading CR3 at CPL=0 is always defined.
        unsafe {
            core::arch::asm!("mov {v}, cr3", v = out(reg) cr3,
                options(nostack, preserves_flags));
        }
        let _ = writeln!(TrapWriter, "  cr3:    {:#018x}", cr3);
    }
    let _ = writeln!(
        TrapWriter,
        "  rip:    {:#018x}   cs:     {:#018x}",
        frame.rip, frame.cs
    );
    let _ = writeln!(
        TrapWriter,
        "  rflags: {:#018x}   rsp:    {:#018x}   ss: {:#018x}",
        frame.rflags, frame.rsp, frame.ss
    );
    let _ = writeln!(
        TrapWriter,
        "  rax:    {:#018x}   rbx:    {:#018x}",
        frame.rax, frame.rbx
    );
    let _ = writeln!(
        TrapWriter,
        "  rcx:    {:#018x}   rdx:    {:#018x}",
        frame.rcx, frame.rdx
    );
    let _ = writeln!(
        TrapWriter,
        "  rsi:    {:#018x}   rdi:    {:#018x}",
        frame.rsi, frame.rdi
    );
    let _ = writeln!(
        TrapWriter,
        "  rbp:    {:#018x}   r8:     {:#018x}",
        frame.rbp, frame.r8
    );
    let _ = writeln!(
        TrapWriter,
        "  r9:     {:#018x}   r10:    {:#018x}",
        frame.r9, frame.r10
    );
    let _ = writeln!(
        TrapWriter,
        "  r11:    {:#018x}   r12:    {:#018x}",
        frame.r11, frame.r12
    );
    let _ = writeln!(
        TrapWriter,
        "  r13:    {:#018x}   r14:    {:#018x}",
        frame.r13, frame.r14
    );
    let _ = writeln!(TrapWriter, "  r15:    {:#018x}", frame.r15);

    // Stack dump: for a control-flow corruption (e.g. RIP at a near-null
    // address) the faulting RIP is useless — the call chain and the
    // corrupted return address live on the stack. Dump raw words from RSP
    // so they can be resolved offline against the kernel ELF
    // (`addr2line -e <elf>`). ALIGN RSP DOWN to 8 rather than requiring
    // 8-alignment: a control-flow corruption often leaves RSP itself
    // misaligned (e.g. the observed wild-`rip` #UD had `rsp` ending in 0xC),
    // and skipping the dump there loses exactly the crash we most need it for.
    // Still guard canonical + non-null so a wild RSP can't cascade to a double
    // fault.
    let sp = frame.rsp & !0x7u64;
    let canonical = sp >= 0x1000 && !(0x0000_8000_0000_0000..0xFFFF_8000_0000_0000).contains(&sp);
    // Nothing is mapped above a kernel stack: reading on from a shallow one
    // would fault right here.
    let stack_end = narf_memory::kstack::stack_containing(sp).map_or(u64::MAX, |(_, top)| top);
    if canonical {
        let _ = writeln!(TrapWriter, "  stack @ rsp {:#018x}:", sp);
        for row in 0..10u64 {
            let base = sp + row * 32;
            if base > stack_end - 32 {
                break;
            }
            let mut w = [0u64; 4];
            for (i, slot) in w.iter_mut().enumerate() {
                // SAFETY: `base` is canonical + 8-aligned; the kernel stack
                // is mapped. A torn RSP is the only risk and is bounded by
                // the canonical guard above (worst case a single nested #PF,
                // which re-enters this handler with the registers already
                // printed).
                *slot = unsafe { core::ptr::read_volatile((base + (i as u64) * 8) as *const u64) };
            }
            let _ = writeln!(
                TrapWriter,
                "    {:#018x}: {:016x} {:016x} {:016x} {:016x}",
                base, w[0], w[1], w[2], w[3]
            );
        }

        // Filtered backtrace: for a control-flow corruption the faulting RIP is
        // garbage, but the stack still holds the return addresses of the frames
        // that led here. Scan a window of stack words for values inside the
        // kernel .text range and print them (with their offset from
        // __text_start, so `addr2line -e <elf> <off>` names each frame) — the
        // approximate call chain, no offline stack-word triage needed.
        // SAFETY: __text_start/__text_end are linker-provided kernel-VA symbols.
        extern "C" {
            static __text_start: u8;
            static __text_end: u8;
        }
        let tstart = core::ptr::addr_of!(__text_start) as u64;
        let tend = core::ptr::addr_of!(__text_end) as u64;
        if tend > tstart {
            let _ = writeln!(
                TrapWriter,
                "  backtrace (stack words in kernel .text [{:#x}..{:#x}], +off = addr2line):",
                tstart, tend
            );
            let mut printed = 0u32;
            for i in 0..128u64 {
                if printed >= 16 || sp + i * 8 > stack_end - 8 {
                    break;
                }
                // SAFETY: same canonical/aligned RSP guard as the dump above.
                let v = unsafe { core::ptr::read_volatile((sp + i * 8) as *const u64) };
                if v >= tstart && v < tend {
                    let _ = writeln!(
                        TrapWriter,
                        "    [{:#06x}] {:#018x}  (+{:#x})",
                        i * 8,
                        v,
                        v - tstart
                    );
                    printed += 1;
                }
            }
            if printed == 0 {
                let _ = writeln!(
                    TrapWriter,
                    "    (no .text return addresses found in window)"
                );
            }
        }
    }

    // Kernel core dump out COM2 (captured by QEMU `-serial file:<path>`), so a
    // kernel crash can be analyzed offline in gdb. Not for a second exception,
    // taken by the panic path itself.
    if !narf_console::panicking_here() {
        let _ = writeln!(
            TrapWriter,
            "*** writing kernel core to COM2 (capture with QEMU -serial file:) ***"
        );
        // SAFETY: fatal path, single-threaded-enough; COM2 is the standard 2nd
        // ISA serial and `frame` is the live trap frame.
        unsafe {
            kcore::dump(frame, stack_end);
        }
        let _ = writeln!(TrapWriter, "*** kernel core written ***");
    }

    // The report is out. After a fatal exception there is nothing to resume:
    // stop the machine, save the log, and end a virtual machine with a
    // non-zero code so cargo narf / verification can see the failure. NMI, #DF
    // and #MC interrupt whatever ran, as an interrupt does (`in_interrupt`).
    let interrupt = if narf_lib::context::in_irq() || matches!(frame.vector, 2 | 8 | 18) {
        " in interrupt"
    } else {
        ""
    };
    narf_console::fatal_exception(format_args!("Fatal exception{interrupt}"), 42)
}

// ── TrapContext impl for the int-0x80 path ─────────────────────────

use narf_userspace::{
    SigDeliveryParams, SyscallArgs, SyscallReturn, TrapContext, SA_ONSTACK, SA_RESTART, SA_SIGINFO,
};

/// Arch-specific `TrapContext` wrapper around a live trap frame.
/// Constructed by the trap paths (signal delivery on an interrupt return,
/// timer preemption) and by the `int 0x80` gate, so handlers get
/// `set_return` + `redirect_to_kernel` bound to the real frame.
struct X86TrapContext<'a> {
    frame: &'a mut TrapFrame,
    args: SyscallArgs,
    /// Servicing an i386 system call (`int 0x80`): `args` are the i386
    /// registers and `set_return` writes only rax (Linux `TS_COMPAT`).
    ia32: bool,
    /// The call number as the trap delivered it (Linux `pt_regs.orig_ax`):
    /// what a restarted call must find in rax again, whatever a handler
    /// wrote there before it parked.
    orig_ax: u64,
}

impl<'a> X86TrapContext<'a> {
    /// The 64-bit register view of a user trap frame: rdi, rsi, rdx, r10,
    /// r8, r9 as the six arguments. (The name is historical: `int 0x80` is
    /// the i386 gate, [`Self::from_int80_ia32`].)
    fn from_int80(frame: &'a mut TrapFrame) -> Self {
        let args = SyscallArgs {
            arg0: frame.rdi,
            arg1: frame.rsi,
            arg2: frame.rdx,
            arg3: frame.r10,
            arg4: frame.r8,
            arg5: frame.r9,
        };
        let orig_ax = frame.rax;
        Self {
            frame,
            args,
            ia32: false,
            orig_ax,
        }
    }

    /// The i386 system-call view of an `int 0x80` frame (Linux
    /// `do_int80_emulation` → `SC_IA32_REGS_TO_ARGS`): ebx, ecx, edx, esi,
    /// edi, ebp as the six arguments, each zero-extended from 32 bits
    /// whatever the upper halves hold (a 64-bit caller's garbage included).
    fn from_int80_ia32(frame: &'a mut TrapFrame) -> Self {
        let args = SyscallArgs {
            arg0: u64::from(frame.rbx as u32),
            arg1: u64::from(frame.rcx as u32),
            arg2: u64::from(frame.rdx as u32),
            arg3: u64::from(frame.rsi as u32),
            arg4: u64::from(frame.rdi as u32),
            arg5: u64::from(frame.rbp as u32),
        };
        // `do_int80_emulation`: `regs->orig_ax = regs->ax & GENMASK(31, 0)`.
        let orig_ax = frame.rax & 0xFFFF_FFFF;
        Self {
            frame,
            args,
            ia32: true,
            orig_ax,
        }
    }
}

impl X86TrapContext<'_> {
    /// Point the frame at a signal handler, with selectors that can run it
    /// whatever the program left in them (Linux `x64_setup_rt_frame`): the
    /// flat stack segment, and for a 64-bit program that is in compatibility
    /// mode 64-bit code again. The handler of an i386 program is i386 code.
    fn enter_handler(&mut self, handler: u64) {
        self.frame.rip = handler;
        self.frame.ss = u64::from(super::gdt::UDATA_SEL);
        if self.in_compat_mode()
            && narf_userspace::active_user_as().is_none_or(|space| !space.is_compat32_layout())
        {
            self.frame.cs = u64::from(super::gdt::UCODE_SEL);
        }
    }
}

impl<'a> TrapContext for X86TrapContext<'a> {
    fn args(&self) -> &SyscallArgs {
        &self.args
    }

    fn set_return(&mut self, ret: SyscallReturn) {
        if self.ia32 {
            // Linux leaves every register but rax as the caller had it.
            self.frame.rax = narf_userspace::compat32::user_rax(ret);
            return;
        }
        self.frame.rax = ret.value;
        self.frame.rdx = ret.status as u64;
    }

    fn in_ia32_syscall(&self) -> bool {
        self.ia32
    }

    fn in_compat_mode(&self) -> bool {
        self.frame.cs == u64::from(super::gdt::UCODE32_SEL)
    }

    fn user_rsp(&self) -> u64 {
        self.frame.rsp
    }

    fn rip(&self) -> u64 {
        self.frame.rip
    }

    fn set_rip(&mut self, rip: u64) {
        self.frame.rip = rip;
    }

    fn redirect_to_kernel(&mut self, rip: u64, rsp: u64) -> bool {
        // Rewrite the CPU-pushed fields so common_trap's iretq
        // lands in kernel mode at the supplied RIP/RSP. CS=KCODE,
        // SS=KDATA match the kernel's data-segment convention.
        // RFLAGS retains the caller's flags — kernel code is
        // prepared for any flag state.
        self.frame.rip = rip;
        self.frame.cs = super::gdt::KCODE_SEL as u64;
        self.frame.rsp = rsp;
        self.frame.ss = super::gdt::KDATA_SEL as u64;
        true
    }

    fn redirect_to_user(&mut self, entry_rip: u64, entry_rsp: u64) -> bool {
        // Rewrite the trap frame so the upcoming iretq lands in
        // user mode at the freshly-loaded program's entry. Used
        // by execve to discard the caller's post-syscall
        // continuation (the old image's text is about to be
        // unmapped) and resume execution in the new image.
        //
        // Selectors: UCODE/UDATA carry RPL=3 so iretq enters CPL=3.
        //
        // RFLAGS: 0x202 = IF (interrupts enabled) + reserved bit
        // 1 (always 1 per Intel SDM Vol 1 §3.4.3). Discards any
        // user-controllable flag state from the caller — the new
        // program starts with a clean flag word.
        //
        // GPRs: zeroed — POSIX execve says the new image observes
        // unspecified register values; zeroing is the most
        // defensible "no information leak from caller" choice.
        // The crt0 / _start prologue reads argv/envp from rsp,
        // not from registers, so no useful information is lost.
        self.frame.rip = entry_rip;
        self.frame.cs = super::gdt::UCODE_SEL as u64;
        self.frame.rsp = entry_rsp;
        self.frame.ss = super::gdt::UDATA_SEL as u64;
        self.frame.rflags = 0x202;
        // Zero GPRs.
        self.frame.rax = 0;
        self.frame.rbx = 0;
        self.frame.rcx = 0;
        self.frame.rdx = 0;
        self.frame.rsi = 0;
        self.frame.rdi = 0;
        self.frame.rbp = 0;
        self.frame.r8 = 0;
        self.frame.r9 = 0;
        self.frame.r10 = 0;
        self.frame.r11 = 0;
        self.frame.r12 = 0;
        self.frame.r13 = 0;
        self.frame.r14 = 0;
        self.frame.r15 = 0;
        true
    }

    unsafe fn save_user_state(&self, out: *mut u8) -> bool {
        use super::user::UserState;
        // SAFETY: caller declared `out` is writable for at least
        // `size_of::<UserState>()` bytes — the trait's contract.
        // SAFETY: Valid memory or trusted environment
        let s = unsafe { &mut *(out as *mut UserState) };
        let f = &self.frame;
        s.r15 = f.r15;
        s.r14 = f.r14;
        s.r13 = f.r13;
        s.r12 = f.r12;
        s.r11 = f.r11;
        s.r10 = f.r10;
        s.r9 = f.r9;
        s.r8 = f.r8;
        s.rbp = f.rbp;
        s.rdi = f.rdi;
        s.rsi = f.rsi;
        s.rdx = f.rdx;
        s.rcx = f.rcx;
        s.rbx = f.rbx;
        s.rax = f.rax;
        s.rip = f.rip;
        s.rflags = f.rflags;
        s.rsp = f.rsp;
        s.valid = 1;
        true
    }

    unsafe fn load_user_state(&mut self, src: *const u8) -> bool {
        use super::user::UserState;
        // Linux's `FLAG_MASK` (x86_64 `ptrace.c`): CF PF AF ZF SF TF DF OF RF
        // AC NT. IF, IOPL and the rest stay as the trap left them.
        const USER_FLAGS: u64 = 0x0005_4DD5;
        // A user frame only: a kernel one is not a thread's to change.
        if (self.frame.cs & 3) != 3 {
            return false;
        }
        // SAFETY: the caller guarantees `src` is a whole, initialised
        // `UserState` (the trait's contract).
        let s = unsafe { &*(src as *const UserState) };
        let f = &mut *self.frame;
        f.r15 = s.r15;
        f.r14 = s.r14;
        f.r13 = s.r13;
        f.r12 = s.r12;
        f.r11 = s.r11;
        f.r10 = s.r10;
        f.r9 = s.r9;
        f.r8 = s.r8;
        f.rbp = s.rbp;
        f.rdi = s.rdi;
        f.rsi = s.rsi;
        f.rdx = s.rdx;
        f.rcx = s.rcx;
        f.rbx = s.rbx;
        f.rax = s.rax;
        // Whatever it is: `iret_fault_trap` answers for one that `iretq`
        // cannot load, as for any other.
        f.rip = s.rip;
        f.rflags = (s.rflags & USER_FLAGS) | (f.rflags & !USER_FLAGS);
        f.rsp = s.rsp;
        self.args = if self.ia32 {
            SyscallArgs {
                arg0: u64::from(f.rbx as u32),
                arg1: u64::from(f.rcx as u32),
                arg2: u64::from(f.rdx as u32),
                arg3: u64::from(f.rsi as u32),
                arg4: u64::from(f.rdi as u32),
                arg5: u64::from(f.rbp as u32),
            }
        } else {
            SyscallArgs {
                arg0: f.rdi,
                arg1: f.rsi,
                arg2: f.rdx,
                arg3: f.r10,
                arg4: f.r8,
                arg5: f.r9,
            }
        };
        true
    }

    fn returning_to_user(&self) -> bool {
        // CS RPL = bits[1:0]. RPL=3 ⇒ user mode. A
        // `redirect_to_kernel`'d frame has CS=KCODE_SEL (RPL=0)
        // so this returns false and the hook short-circuits.
        (self.frame.cs & 3) == 3
    }

    fn deliver_signal(&mut self, params: &SigDeliveryParams) -> bool {
        // POSIX-compliant signal delivery. Honours three sa_flags:
        //
        //   * SA_RESTART: when set + the outer trap is a restartable
        //     syscall trap, rewinds the SAVED RIP (the one sigreturn
        //     restores) by 2 — both `int 0x80` (CD 80) and `syscall`
        //     (0F 05) are 2-byte instructions, so the next iretq
        //     after the handler lands ON the syscall instruction,
        //     not just after it. Re-executing the trap instruction
        //     is how Linux implements "restartable interrupted
        //     syscalls" — see arch/x86/kernel/signal_64.c
        //     `setup_rt_frame` + arch/x86/kernel/signal.c
        //     `handle_signal`.
        //
        //   * SA_ONSTACK: when set + a non-disabled altstack is
        //     supplied via `params.altstack_sp`/`altstack_size`,
        //     builds the sigframe at the top of the altstack
        //     instead of the user RSP. Matches Linux's
        //     `sas_ss_sp + sas_ss_size` (`sigsp` in
        //     arch/x86/kernel/signal.c).
        //
        //   * SA_SIGINFO: when set, lays out a full
        //     `struct rt_sigframe` (siginfo_t + ucontext_t per
        //     arch/x86/include/uapi/asm/ucontext.h) on the
        //     selected stack and sets the handler's RSI = &info,
        //     RDX = &ucontext so the 3-arg
        //     `void(int, siginfo_t *, void *)` shape is observed.
        //
        // Stack layout after delivery (low → high addresses):
        //
        //   Classic (no SA_SIGINFO):
        //     [new_rsp + 0  ]  fallback_return       (8 B)
        //     [new_rsp + 8  ]  SigContext            (176 B)
        //
        //   SA_SIGINFO (rt_sigframe, Linux order — see
        //   narf_arch::x86_64::sigframe):
        //     [new_rsp + 0   ]  fallback_return      (8 B)
        //     [new_rsp + 8   ]  ucontext             (304 B, per Linux
        //                                             arch/x86/include/uapi/asm/ucontext.h
        //                                             — uc_flags +
        //                                             uc_link +
        //                                             uc_stack +
        //                                             mcontext_t +
        //                                             sigmask)
        //     [new_rsp + 312 ]  siginfo_t            (128 B)
        //     … xstate area (64-byte aligned) up to the stack top
        //
        // `params.handler` is what libc registered via sigaction.
        // For a classic handler this is a trampoline that calls
        // sys_sigreturn (Linux x86_64 numbers it 15 for sigreturn;
        // NARF uses 187) at the end. For an SA_SIGINFO handler the
        // trampoline reads ucontext.uc_mcontext when restoring.
        let fallback_return = if params.restorer != 0 {
            params.restorer
        } else {
            self.frame.rip
        };
        let want_siginfo = (params.flags & SA_SIGINFO) != 0;
        let want_altstack = (params.flags & SA_ONSTACK) != 0 && params.altstack_sp != 0;
        // Naive handlers (no SA_SIGINFO, no SA_ONSTACK, no restorer)
        // don't have a libc trampoline to call sigreturn — they `ret`
        // directly and the kernel must arrange for that `ret` to land
        // at the resumption RIP with RSP within the SysV red zone of
        // the original user RSP. Use a minimal 16-byte `[saved_rip,
        // signum]` push; handler ret pops saved_rip, RSP ends at
        // orig_rsp - 8 (red-zone safe). Wave-79: full SigContext
        // layout shifted RSP by ~300 B which broke any post-handler
        // stack-relative access in the trapped code.
        let minimal_push = !want_siginfo && !want_altstack && params.restorer == 0;

        // Modern Linux (rt_sigaction) always uses the rt_sigframe
        // layout if a restorer is present, because the restorer
        // will call rt_sigreturn which expects that layout.
        let force_rt = params.restorer != 0;

        // Frame size depends on layout choice.
        let frame_size = if want_siginfo || force_rt {
            // 8 (fallback) + 128 (siginfo) + size_of::<UContext>().
            8 + 128 + (core::mem::size_of::<UContext>() as u64)
        } else if minimal_push {
            // [saved_rip, signum] only — naive-handler-safe.
            16
        } else {
            // SA_ONSTACK w/o SA_SIGINFO — libc trampoline reads
            // SigContext via RSI and calls sigreturn at end.
            8 + (core::mem::size_of::<SigContext>() as u64)
        };

        // ... (red zone and alignment logic)
        const SYSV_RED_ZONE: u64 = 128;
        let stack_top = if want_altstack {
            params.altstack_sp.wrapping_add(params.altstack_size)
        } else {
            self.frame.rsp.wrapping_sub(SYSV_RED_ZONE)
        };
        // rt frames follow Linux's `rt_sigframe` exactly (shared layout in
        // `narf_arch::x86_64::sigframe`): pretcode, ucontext, siginfo, and the
        // interrupted context's FPU/xstate area carved above the frame
        // (`fpu__alloc_mathframe`). rt_sigreturn restores it via
        // `mcontext.fpstate`, so the handler may clobber any vector state.
        let rt_frame = want_siginfo || force_rt;
        let rt_layout =
            narf_arch::x86_64::sigframe::layout(stack_top, narf_arch::x86_64::sigframe::fp_bytes());
        let fpstate_vaddr = if rt_frame { rt_layout.fpstate } else { 0 };
        let new_rsp = if rt_frame {
            rt_layout.rsp
        } else {
            (stack_top.wrapping_sub(frame_size) & !0xFu64) | 0x8
        };

        // The context the handler returns into, Linux `handle_signal`:
        //  * restart-pending frame (`prerewound_syscall`: a blocking park
        //    already rewound RIP onto the 2-byte gate): SA_RESTART on a
        //    restartable call keeps the rewind — it IS the restart — and
        //    reloads the call number (`regs->ax = regs->orig_ax`); anything
        //    else completes the call as -EINTR past the instruction.
        //  * completed frame + SA_RESTART restartable: rewind by 2 so the
        //    handler's return re-issues the call.
        //  * completed frame otherwise: resume exactly where it stopped.
        // The same three shapes as `UserStateCtx`'s writer on the
        // `syscall` path (`deliver_signal_into_state`).
        const EINTR_RAX: u64 = (-4i64) as u64;
        let restart = (params.flags & SA_RESTART) != 0 && params.restartable_syscall;
        let (saved_rip, saved_rax) = if params.prerewound_syscall {
            if restart {
                (self.frame.rip, self.orig_ax)
            } else {
                (self.frame.rip.wrapping_add(2), EINTR_RAX)
            }
        } else if restart {
            (self.frame.rip.wrapping_sub(2), self.frame.rax)
        } else {
            (self.frame.rip, self.frame.rax)
        };

        if want_siginfo || force_rt {
            // rt_sigframe path: [pretcode][ucontext][siginfo] + xstate above.
            let siginfo_vaddr = rt_layout.info;
            let uctx_vaddr = rt_layout.uc;

            // Materialize a deferred task image before capturing it. Merely
            // executing CLTS here would desynchronise the scheduler's CR0.TS
            // mirror and could save another task's registers into this frame.
            // For a legacy/non-own-stack context with no published image, the
            // same API still clears TS and its scheduler mirror together.
            let _ = narf_scheduler::stackful::materialize_current_user_fpu();
            // SAFETY: CPL=0 with CR4.OSFXSR/OSXSAVE set (boot-validated); the
            // interrupted task's FPU state is live after materialization.
            let fp = unsafe { narf_arch::x86_64::sigframe::capture() };
            let keys = narf_arch::x86_64::pku::HandlerKeys::open();

            let uctx = UContext {
                // `frame_uc_flags`: SS is saved, strict-restore on 64-bit,
                // and UC_FP_XSTATE when the FPU area is an xstate image.
                uc_flags: narf_arch::x86_64::sigframe::UC_SIGCONTEXT_SS
                    | narf_arch::x86_64::sigframe::UC_STRICT_RESTORE_SS
                    | if fp.is_xstate() {
                        narf_arch::x86_64::sigframe::UC_FP_XSTATE
                    } else {
                        0
                    },
                uc_link: 0,
                uc_stack_sp: params.altstack_sp,
                uc_stack_flags: if want_altstack {
                    1 /* SS_ONSTACK */
                } else {
                    0
                },
                _pad: 0,
                uc_stack_size: params.altstack_size,
                uc_mcontext: McContext {
                    r8: self.frame.r8,
                    r9: self.frame.r9,
                    r10: self.frame.r10,
                    r11: self.frame.r11,
                    r12: self.frame.r12,
                    r13: self.frame.r13,
                    r14: self.frame.r14,
                    r15: self.frame.r15,
                    rdi: self.frame.rdi,
                    rsi: self.frame.rsi,
                    rbp: self.frame.rbp,
                    rbx: self.frame.rbx,
                    rdx: self.frame.rdx,
                    rax: saved_rax,
                    rcx: self.frame.rcx,
                    rsp: self.frame.rsp,
                    rip: saved_rip,
                    rflags: self.frame.rflags,
                    cs: self.frame.cs as u16,
                    gs: 0,
                    fs: 0,
                    ss: self.frame.ss as u16,
                    err: 0,
                    trapno: self.frame.vector,
                    oldmask: 0,
                    cr2: params.si_addr,
                    fpstate: fpstate_vaddr,
                    reserved: [0; 8],
                },
                uc_sigmask: narf_userspace::signal_mask_for_delivery(),
            };

            let info = params.siginfo_bytes();
            // SAFETY: each source is a live kernel object; destinations are
            // within the preflighted frame. Each guarded copy catches a racing
            // permission/unmap fault and leaves the trap frame unredirected;
            // `&&` short-circuits at the first failure exactly as the previous
            // `||` chain of negations did.
            let delivered = unsafe {
                signal_copy_to_user(new_rsp, &fallback_return)
                    && signal_copy_to_user(siginfo_vaddr, &info)
                    && signal_copy_to_user(uctx_vaddr, &uctx)
                    && signal_copy_bytes_to_user(fpstate_vaddr, fp.bytes())
            };
            if !delivered {
                return false;
            }
            keys.enter_handler();

            self.frame.rsp = new_rsp;
            self.frame.rdi = params.signum as u64;
            self.frame.rsi = siginfo_vaddr;
            self.frame.rdx = uctx_vaddr;
            self.enter_handler(params.handler);
            true
        } else if minimal_push {
            // Naive-handler path: [saved_rip, signum] only. Handler
            // ret pops saved_rip, RSP lands within the SysV red zone
            // of orig_rsp so the trapped code resumes cleanly without
            // calling sigreturn.
            //
            let minimal = [saved_rip, params.signum as u64];
            // SAFETY: kernel source is live; guarded user destination catches
            // a concurrent VMA permission/removal race.
            if unsafe { !signal_copy_to_user(new_rsp, &minimal) } {
                return false;
            }
            self.frame.rsp = new_rsp;
            self.frame.rdi = params.signum as u64;
            // No SigContext laid down — RSI is set to new_rsp+8
            // (the signum slot) only so a future trampoline-aware
            // handler that inspects RSI sees a defined value rather
            // than a stale register.
            self.frame.rsi = new_rsp + 8;
            self.enter_handler(params.handler);
            true
        } else {
            // SA_ONSTACK trampoline path: [fallback_return][SigContext].
            // The libc trampoline reads SigContext via RSI and calls
            // sigreturn to restore the trapped register state.
            let ctx_vaddr = new_rsp.wrapping_add(8);
            let ctx = SigContext {
                r15: self.frame.r15,
                r14: self.frame.r14,
                r13: self.frame.r13,
                r12: self.frame.r12,
                r11: self.frame.r11,
                r10: self.frame.r10,
                r9: self.frame.r9,
                r8: self.frame.r8,
                rbp: self.frame.rbp,
                rdi: self.frame.rdi,
                rsi: self.frame.rsi,
                rdx: self.frame.rdx,
                rcx: self.frame.rcx,
                rbx: self.frame.rbx,
                rax: saved_rax,
                rip: saved_rip,
                rflags: self.frame.rflags,
                rsp: self.frame.rsp,
                signum: params.signum as u64,
                _pad: [0; 3],
            };

            // SAFETY: see SA_SIGINFO branch. Guard both copies so a sibling's
            // racing VMA mutation cannot turn signal delivery into a kernel
            // fault. A partial frame is harmless because the caller applies
            // the signal's default action on `false`; `&&` short-circuits at
            // the first failure exactly as the previous `||` chain did.
            let delivered = unsafe {
                signal_copy_to_user(new_rsp, &fallback_return)
                    && signal_copy_to_user(ctx_vaddr, &ctx)
            };
            if !delivered {
                return false;
            }

            self.frame.rsp = new_rsp;
            self.frame.rdi = params.signum as u64;
            // The trampoline reads sigcontext via rsi (libc convention).
            self.frame.rsi = ctx_vaddr;
            self.enter_handler(params.handler);
            true
        }
    }

    fn perform_sigreturn(&mut self, sc_vaddr: u64, is_rt: bool) -> bool {
        // SAFETY: same conditions as deliver_signal — we're at CPL=0
        // holding the trap frame for the calling task; sc_vaddr is
        // the explicit sigcontext addr the trampoline forwarded
        // (originally set in RSI by deliver_signal).
        // SAFETY: Valid memory or trusted environment
        unsafe { perform_sigreturn(self, sc_vaddr, is_rt) }
    }

    fn dump_gprs(&self) {
        use core::fmt::Write;
        let f = &self.frame;
        // #PF error code bits: P(0)=1 protection vs 0 not-present,
        // W(1)=write, U(2)=user, RSVD(3), I(4)=instr-fetch.
        let ec = f.error_code;
        let _ = writeln!(
            narf_console::Writer,
            "  pf-errcode={:#x} [P={} W={} U={} RSVD={} I={}]",
            ec,
            ec & 1,
            (ec >> 1) & 1,
            (ec >> 2) & 1,
            (ec >> 3) & 1,
            (ec >> 4) & 1
        );
        // Fatal-path-only context evidence.  Keep this out of the trap hot
        // path: an intermittent SMP fault is timing-sensitive, while a CR3
        // read here happens only after the process has already taken its
        // terminal default action.
        // SAFETY: MOV from CR3 is always legal at CPL=0 and has no side
        // effects; the arch wrapper supplies the required compiler fences.
        let cr3 = unsafe { narf_arch::x86_64::cr::read_cr3() };
        let _ = writeln!(
            narf_console::Writer,
            "  live-cr3={:#018x} root={:#018x} pcid={}",
            cr3,
            cr3 & 0x000f_ffff_ffff_f000,
            cr3 & 0xfff
        );
        let _ = writeln!(
            narf_console::Writer,
            "  gpr: rax={:x} rbx={:x} rcx={:x} rdx={:x} rsi={:x} rdi={:x} rbp={:x}",
            f.rax,
            f.rbx,
            f.rcx,
            f.rdx,
            f.rsi,
            f.rdi,
            f.rbp
        );
        let _ = writeln!(
            narf_console::Writer,
            "  gpr: r8={:x} r9={:x} r10={:x} r11={:x} r12={:x} r13={:x} r14={:x} r15={:x}",
            f.r8,
            f.r9,
            f.r10,
            f.r11,
            f.r12,
            f.r13,
            f.r14,
            f.r15
        );
    }
}

/// Linux-compatible `struct sigcontext` / `struct mcontext_t` on
/// x86_64. Layout exactly matches
/// `arch/x86/include/uapi/asm/sigcontext.h` so the libc shim's
/// `getcontext` / `swapcontext` / debugger-side unwinders can walk
/// it. Embedded inside `UContext` below.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct McContext {
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rsp: u64,
    pub rip: u64,
    pub rflags: u64,
    pub cs: u16,
    pub gs: u16,
    pub fs: u16,
    pub ss: u16,
    pub err: u64,
    pub trapno: u64,
    pub oldmask: u64,
    pub cr2: u64,
    /// User-mode FP state pointer (0 = none). For rt frames this
    /// points at the FXSAVE64 area the delivery path carves above
    /// the frame; rt_sigreturn restores the FPU register file from
    /// it. Legacy frames leave it 0 (no FPU save/restore).
    pub fpstate: u64,
    pub reserved: [u64; 8],
}

/// Linux-compatible `struct ucontext` on x86_64. Layout per
/// `arch/x86/include/uapi/asm/ucontext.h`:
///   uc_flags, uc_link, uc_stack (sigaltstack), uc_mcontext,
///   uc_sigmask.
/// Pushed onto the user stack alongside `siginfo_t` when SA_SIGINFO
/// is set. The 3-arg handler receives `&ucontext` in RDX.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct UContext {
    pub uc_flags: u64,
    pub uc_link: u64,
    pub uc_stack_sp: u64,
    pub uc_stack_flags: i32,
    // 4 bytes pad to align uc_stack_size to 8 bytes — matches the
    // Linux `stack_t` layout (`ss_size` is `size_t` after a 4-byte
    // hole on 64-bit). A field, so that it is written as zeros.
    pub _pad: u32,
    pub uc_stack_size: u64,
    pub uc_mcontext: McContext,
    pub uc_sigmask: u64,
}

/// Saved register state for a signal-delivery sigreturn round-trip
/// (the classic non-SA_SIGINFO frame).
/// Layout matches what `sys_sigreturn` reads back from user RSP+8.
/// Wire-stable: the libc-side trampoline / debugger walks the same
/// shape.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct SigContext {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub rip: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub signum: u64,
    pub _pad: [u64; 3],
}

/// Restore a SigContext frame at user RSP+8 into the live trap
/// frame. Called from `sys_sigreturn`. The user RSP at entry is
/// pointing at the trampoline-return slot; the SigContext sits 8
/// bytes above. After restore the trap path's iretq lands the user
/// back at the saved RIP with full register state.
///
/// # Safety
/// Must be called from the int-0x80 trap-handler context after
/// kernel_syscall_entry has run; `self.frame` is the live trap
/// frame about to be popped by iretq.
unsafe fn perform_sigreturn(ctx: &mut X86TrapContext<'_>, sc_vaddr: u64, is_rt: bool) -> bool {
    if (ctx.frame.cs & 3) != 3 {
        return false;
    }
    if sc_vaddr == 0 {
        return false;
    }

    // `is_rt` is the layout the kernel RECORDED when it delivered this signal
    // (deliver_signal's `want_siginfo || force_rt`), threaded down from
    // sys_sigreturn. We must NOT re-derive it from user memory: the previous
    // code sniffed `si_signo` at sc_vaddr+0 and treated 0<n<64 as rt, but that
    // word is user-controlled / layout-dependent, and a wrong guess read RIP
    // from the rt mcontext offset (sc_vaddr+168) over a legacy frame — landing
    // on the frame's `cs`/`ss` selector fields, so the restored RIP became a
    // tiny RPL-3 selector value and the iretq #UD'd. rt_sigframe (Linux x86_64):
    //   off 0 pretcode, off 8 siginfo, off 136 ucontext, off 176 mcontext.

    let (
        sc_rip,
        sc_rsp,
        sc_rax,
        sc_rbx,
        sc_rcx,
        sc_rdx,
        sc_rsi,
        sc_rdi,
        sc_rbp,
        sc_r8,
        sc_r9,
        sc_r10,
        sc_r11,
        sc_r12,
        sc_r13,
        sc_r14,
        sc_r15,
        sc_rflags,
    );

    if is_rt {
        // RT frame. `sc_vaddr` is the siginfo address (RSI at delivery, or
        // `rsp + UCONTEXT_BYTES` once the restorer popped pretcode); the
        // ucontext sits directly below it (`narf_arch::x86_64::sigframe`).
        let mc_vaddr = narf_arch::x86_64::sigframe::uc_from_info(sc_vaddr)
            .wrapping_add(narf_arch::x86_64::sigframe::MCONTEXT_OFFSET);
        // SAFETY: the caller's address space is active, and an `McContext` is
        // all integers. A forged frame address is a bad frame.
        let Some(mc) = (unsafe { narf_userspace::signal_frame::read::<McContext>(mc_vaddr) })
        else {
            return false;
        };
        sc_rip = mc.rip;
        sc_rsp = mc.rsp;
        sc_rax = mc.rax;
        sc_rbx = mc.rbx;
        sc_rcx = mc.rcx;
        sc_rdx = mc.rdx;
        sc_rsi = mc.rsi;
        sc_rdi = mc.rdi;
        sc_rbp = mc.rbp;
        sc_r8 = mc.r8;
        sc_r9 = mc.r9;
        sc_r10 = mc.r10;
        sc_r11 = mc.r11;
        sc_r12 = mc.r12;
        sc_r13 = mc.r13;
        sc_r14 = mc.r14;
        sc_r15 = mc.r15;
        sc_rflags = mc.rflags;
        // Restore the FPU/xstate area the delivery path saved
        // (`fpu__restore_sig`): the handler may have clobbered any vector
        // register. A zero fpstate (legacy/foreign frame) restores nothing;
        // a malformed xstate header is a bad frame (XRSTOR would #GP).
        if mc.fpstate != 0 {
            // A handler can be preempted after delivery and resume without
            // touching SIMD before entering rt_sigreturn. In that case the
            // task image is deferred and CR0.TS is armed here. Materialize it
            // before the restore so the scheduler keeps hardware ownership
            // live after the interrupted image replaces the handler image.
            let _ = narf_scheduler::stackful::materialize_current_user_fpu();
            // SAFETY: CPL=0 with CR4.OSFXSR/OSXSAVE set; FPU ownership was
            // materialized above. Each user read is fault-guarded.
            let restored = unsafe {
                narf_arch::x86_64::sigframe::restore(mc.fpstate, |addr, dst| {
                    narf_userspace::signal_frame::read_bytes(addr, dst)
                })
            };
            if restored.is_err() {
                return false;
            }
        }
    } else {
        // Legacy SigContext.
        // SAFETY: as above; a `SigContext` is all integers too.
        let Some(sc) = (unsafe { narf_userspace::signal_frame::read::<SigContext>(sc_vaddr) })
        else {
            return false;
        };
        sc_rip = sc.rip;
        sc_rsp = sc.rsp;
        sc_rax = sc.rax;
        sc_rbx = sc.rbx;
        sc_rcx = sc.rcx;
        sc_rdx = sc.rdx;
        sc_rsi = sc.rsi;
        sc_rdi = sc.rdi;
        sc_rbp = sc.rbp;
        sc_r8 = sc.r8;
        sc_r9 = sc.r9;
        sc_r10 = sc.r10;
        sc_r11 = sc.r11;
        sc_r12 = sc.r12;
        sc_r13 = sc.r13;
        sc_r14 = sc.r14;
        sc_r15 = sc.r15;
        sc_rflags = sc.rflags;
    }

    ctx.frame.r15 = sc_r15;
    ctx.frame.r14 = sc_r14;
    ctx.frame.r13 = sc_r13;
    ctx.frame.r12 = sc_r12;
    ctx.frame.r11 = sc_r11;
    ctx.frame.r10 = sc_r10;
    ctx.frame.r9 = sc_r9;
    ctx.frame.r8 = sc_r8;
    ctx.frame.rbp = sc_rbp;
    ctx.frame.rdi = sc_rdi;
    ctx.frame.rsi = sc_rsi;
    ctx.frame.rdx = sc_rdx;
    ctx.frame.rcx = sc_rcx;
    ctx.frame.rbx = sc_rbx;
    ctx.frame.rax = sc_rax;
    ctx.frame.rip = sc_rip;

    // CF | PF | AF | ZF | SF | TF | DF | OF — every flag user code may
    // depend on across a signal (arithmetic flags decide branches; DF steers
    // rep movs). The rest (IF, IOPL, NT, RF, VM, AC, VIF, VIP) stays as the
    // task entered with it, so interrupts are on in user mode whatever the
    // frame says.
    const SAFE_RFLAGS: u64 = 0xDD5;
    let preserved = sc_rflags & SAFE_RFLAGS;
    let kept_kernel = ctx.frame.rflags & !SAFE_RFLAGS;
    ctx.frame.rflags = preserved | kept_kernel;
    ctx.frame.rsp = sc_rsp;
    true
}

// ── Smokes for the SA_* delivery flags ─────────────────────────────
//
// Synthetic-frame tests for the three sa_flags the arch
// `deliver_signal` honours: SA_RESTART (RIP rewind), SA_ONSTACK
// (altstack frame placement), and SA_SIGINFO (3-arg ucontext push).
// Each smoke builds a fresh `TrapFrame` with deterministic register
// sentinels, wraps it in `X86TrapContext`, calls `deliver_signal`
// with a tailored `SigDeliveryParams`, and then asserts the
// outputs — the rewritten trap-frame fields and the bytes the
// arch wrote into the in-memory "user stack" buffer.
//
// The "user stack" is a kernel-resident `[u64; N]` aligned to 16
// bytes. The arch's `deliver_signal` writes to it via
// `write_volatile` through a raw vaddr — which is perfectly
// well-defined when the vaddr is a kernel-mapped pointer.

use narf_kernel_test::{kernel_test_in, TestResult};

/// Aligned scratch region used as a synthetic user stack for the
/// SA_* smokes. 4 KiB is well over the largest sigframe NARF lays
/// (~440 B for SA_SIGINFO + the 512 B aligned fpstate carve + the
/// SysV red-zone reserve, ~1.1 KiB total), so the alignment-rounded
/// base + frame_size never escapes the buffer.
#[repr(C, align(16))]
struct SmokeStack {
    bytes: [u8; 4096],
}

impl SmokeStack {
    const fn new() -> Self {
        Self { bytes: [0; 4096] }
    }

    /// Top-of-stack vaddr — what the test plants in `frame.rsp` so
    /// the arch's `sigsp(rsp - 128 - frame_size)` arithmetic lands
    /// at a valid offset inside `bytes`.
    fn top(&self) -> u64 {
        self.bytes.as_ptr() as u64 + self.bytes.len() as u64
    }

    /// Base of the buffer — what the test passes as
    /// `altstack_sp` for SA_ONSTACK smokes. `altstack_size` is the
    /// buffer length.
    fn base(&self) -> u64 {
        self.bytes.as_ptr() as u64
    }
}

/// Build a TrapFrame with each GP register set to a unique
/// sentinel so the arch's sigcontext write is easy to verify.
fn smoke_signal_trap_frame(rip: u64, rsp: u64) -> TrapFrame {
    TrapFrame {
        domain_state: 0,
        domain_kind: 0,
        r15: 0xF1F1_F1F1_F1F1_F1F1,
        r14: 0xE2E2_E2E2_E2E2_E2E2,
        r13: 0xD3D3_D3D3_D3D3_D3D3,
        r12: 0xC4C4_C4C4_C4C4_C4C4,
        r11: 0xB5B5_B5B5_B5B5_B5B5,
        r10: 0xA6A6_A6A6_A6A6_A6A6,
        r9: 0x9797_9797_9797_9797,
        r8: 0x8888_8888_8888_8888,
        rbp: 0x7979_7979_7979_7979,
        rdi: 0x6A6A_6A6A_6A6A_6A6A,
        rsi: 0x5B5B_5B5B_5B5B_5B5B,
        rdx: 0x4C4C_4C4C_4C4C_4C4C,
        rcx: 0x3D3D_3D3D_3D3D_3D3D,
        rbx: 0x2E2E_2E2E_2E2E_2E2E,
        rax: 0x1F1F_1F1F_1F1F_1F1F,
        vector: 128,
        error_code: 0,
        rip,
        cs: 0x33, // UCODE_SEL with RPL=3
        rflags: 0x202,
        rsp,
        ss: 0x2B, // UDATA_SEL with RPL=3
    }
}

/// SA_RESTART: when a restartable syscall is interrupted by a
/// signal whose handler has `SA_RESTART`, the SAVED RIP (the one
/// sigreturn will restore on handler return) must be rewound by
/// 2 bytes so the user re-executes `int 0x80`.
fn smoke_x86_64_sa_restart_rewinds_saved_rip() -> TestResult {
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let stack = SmokeStack::new();
    // Post-trap RIP (the instruction AFTER int 0x80). Saved RIP
    // for SA_RESTART must land 2 bytes earlier — the int 0x80
    // opcode itself.
    const POST_TRAP_RIP: u64 = 0xC0FF_EE00_C0FF_EE12;
    let mut frame = smoke_signal_trap_frame(POST_TRAP_RIP, stack.top());
    let _ = stack.base(); // silence dead-store warning in builds w/o assertions

    let params = SigDeliveryParams {
        handler: 0xDEAD_BEEF_F00D_F00D,
        restorer: 0,
        signum: 10,
        flags: SA_RESTART,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: true,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };

    let mut ctx = X86TrapContext::from_int80(&mut frame);
    let ok = ctx.deliver_signal(&params);
    if !ok {
        return TestResult::Fail("deliver_signal returned false");
    }

    // Wave-79: naive-handler-safe minimal push. The saved RIP the
    // handler's `ret` will pop sits at [frame.rsp + 0]; no
    // SigContext is laid down (SA_RESTART without SA_SIGINFO /
    // SA_ONSTACK).
    let new_rsp = frame.rsp;
    // SAFETY: arch wrote a u64 saved_rip to this aligned vaddr just
    // above; reading it back from the same process is sound.
    // SAFETY: Valid memory or trusted environment
    let saved_rip = unsafe { core::ptr::read_volatile(new_rsp as *const u64) };
    if saved_rip != POST_TRAP_RIP.wrapping_sub(2) {
        return TestResult::Fail("SA_RESTART did not rewind saved RIP by 2");
    }
    // RDI must carry the signum for the 1-arg handler call.
    if frame.rdi != 10 {
        return TestResult::Fail("RDI not set to signum");
    }
    if frame.rip != 0xDEAD_BEEF_F00D_F00D {
        return TestResult::Fail("RIP not set to handler entry");
    }
    TestResult::Pass
}
kernel_test_in!("frame/x86_64", smoke_x86_64_sa_restart_rewinds_saved_rip);

/// An `int 0x80` call that parked for re-execution (RIP already rewound onto
/// the gate, `prerewound_syscall`) and is then interrupted by a handled
/// signal gets Linux `handle_signal`'s two outcomes over `-ERESTARTSYS`: with
/// SA_RESTART the frame resumes ON `int 0x80` with eax reloaded from the
/// call number (`regs->ax = regs->orig_ax`), whatever the park left in rax;
/// without it the call completes as -EINTR past the instruction. A rewind of
/// the already-rewound RIP would land two bytes inside the previous
/// instruction.
fn smoke_x86_64_int80_restart_pending_frame_reloads_eax_or_is_eintr() -> TestResult {
    const GATE_RIP: u64 = 0x0040_1234;
    // eax = i386 read (3), with a 64-bit caller's garbage above it.
    const ENTRY_RAX: u64 = 0xDEAD_0000_0000_0003;
    let mcontext = |field: usize| core::mem::offset_of!(UContext, uc_mcontext) + field;
    for (flags, want_rip, want_rax) in [
        (SA_SIGINFO | SA_RESTART, GATE_RIP, 3u64),
        (SA_SIGINFO, GATE_RIP + 2, (-4i64) as u64),
    ] {
        let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
        let stack = SmokeStack::new();
        let mut frame = smoke_signal_trap_frame(GATE_RIP, stack.top());
        frame.rax = ENTRY_RAX;
        let params = SigDeliveryParams {
            handler: 0xCAFE_F00D,
            restorer: 0,
            signum: 10,
            flags,
            altstack_sp: 0,
            altstack_size: 0,
            restartable_syscall: true,
            prerewound_syscall: true,
            si_raw: None,
            si_code: 0,
            si_addr: 0,
            si_value: 0,
            si_pid: 0,
            si_uid: 0,
        };
        let mut ctx = X86TrapContext::from_int80_ia32(&mut frame);
        // What a handler may leave behind before it parks.
        ctx.set_return(SyscallReturn::invalid_op());
        if !ctx.deliver_signal(&params) {
            return TestResult::Fail("deliver_signal returned false");
        }
        let uc = frame.rdx;
        // SAFETY: the frame writer just laid the ucontext at `uc`, inside
        // this test's kernel-resident stack buffer.
        let (rip, rax) = unsafe {
            (
                ((uc + mcontext(core::mem::offset_of!(McContext, rip)) as u64) as *const u64)
                    .read_unaligned(),
                ((uc + mcontext(core::mem::offset_of!(McContext, rax)) as u64) as *const u64)
                    .read_unaligned(),
            )
        };
        if rip != want_rip {
            return TestResult::Fail(
                "a restart-pending int 0x80 frame saved the wrong RIP (re-rewound or not completed)",
            );
        }
        if rax != want_rax {
            return TestResult::Fail(
                "a restart-pending int 0x80 frame saved the wrong rax (not orig eax / -EINTR)",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64-int80-restart",
    smoke_x86_64_int80_restart_pending_frame_reloads_eax_or_is_eintr
);

/// Robustness: when a signal is delivered to a *real* user task (an active
/// address space is present) but the target stack range can't be backed —
/// a stack overflow during delivery, e.g. a SIGSEGV handler that itself
/// faults and walks the stack down one rt_sigframe at a time —
/// `deliver_signal` must REFUSE (return false) so the caller force-applies
/// the default action (terminate). Letting the CPL=0 frame write fault
/// unrecoverably instead panics the whole kernel for one runaway task; this
/// is the SMP `chroot_run` #PF that guarded uaccess converts into a refused
/// delivery (Linux's `force_sigsegv` model).
fn smoke_x86_64_deliver_signal_refuses_unbacked_user_stack() -> TestResult {
    use alloc::sync::Arc;
    use narf_memory::AddressSpace;

    // Present an EMPTY address space: every user vaddr is unbacked and not
    // growable (no STACK_GUARD region), so guarded uaccess must recover the
    // fault. `AddressSpace::empty()` has root=0, but the unbacked path never
    // dereferences the root (no region matches → Unmapped before any walk).
    fn empty_as_lookup() -> Option<Arc<AddressSpace>> {
        Some(Arc::new(AddressSpace::empty()))
    }

    let saved = narf_userspace::address_space_lookup();
    narf_userspace::install_address_space_lookup(empty_as_lookup);

    // A canonical user-half RSP with nothing mapped beneath it. SA_SIGINFO
    // selects the largest (rt_sigframe) layout — the case most prone to
    // straddle an unmapped page.
    let user_rsp = 0x0000_7fff_0000_0000u64;
    let mut frame = smoke_signal_trap_frame(0xC0FF_EE00_1234_5678, user_rsp);
    let params = SigDeliveryParams {
        handler: 0xDEAD_BEEF_F00D_F00D,
        restorer: 0,
        signum: 11,
        flags: SA_SIGINFO,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };
    let mut ctx = X86TrapContext::from_int80(&mut frame);
    let refused = !ctx.deliver_signal(&params);

    // Restore the original lookup BEFORE returning so the live kernel /
    // other tests see their real per-task AS resolver again.
    narf_userspace::restore_address_space_lookup(saved);

    if !refused {
        return TestResult::Fail(
            "deliver_signal placed a frame on an unbacked user stack (would #PF-panic the kernel)",
        );
    }
    // A refused delivery must not have mutated the trap frame (no partial
    // write / RIP redirect to the handler).
    if frame.rip != 0xC0FF_EE00_1234_5678 {
        return TestResult::Fail("deliver_signal mutated RIP despite refusing delivery");
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_deliver_signal_refuses_unbacked_user_stack
);

/// The signal-frame write itself must be fault guarded because a CLONE_VM
/// sibling may unmap the page before the supervisor copy. Model that state
/// with an active but empty AS: the copy must return false through the
/// recoverable #PF probe, not panic.
fn smoke_x86_64_signal_copy_survives_racing_unmap() -> TestResult {
    use alloc::sync::Arc;
    use narf_memory::AddressSpace;

    fn empty_as_lookup() -> Option<Arc<AddressSpace>> {
        Some(Arc::new(AddressSpace::empty()))
    }

    let saved = narf_userspace::address_space_lookup();
    narf_userspace::install_address_space_lookup(empty_as_lookup);
    let word = 0x5152_5354_5556_5758u64;
    // SAFETY: the kernel source is live. The unmapped user destination is
    // deliberate and is exactly what the guarded helper is required to catch.
    let caught = unsafe { !signal_copy_to_user(0x0000_7000_0000_0000, &word) };
    narf_userspace::restore_address_space_lookup(saved);

    if caught {
        TestResult::Pass
    } else {
        TestResult::Fail("signal copy accepted an unmapped raced-away destination")
    }
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_signal_copy_survives_racing_unmap
);

/// `setup_rt_frame` and `rt_sigreturn` ask `access_ok` about the frame: neither
/// goes to memory that is not the program's, whatever the stack pointer or the
/// alternate stack says.
fn smoke_x86_64_signal_frame_stays_in_user_memory() -> TestResult {
    const FILL: u8 = 0xA5;
    const RIP: u64 = 0x0040_1000;
    let mut stack = SmokeStack::new();
    stack.bytes.fill(FILL);
    let intact = |stack: &SmokeStack| {
        // SAFETY: in the buffer. Volatile, as nothing else says that it can
        // have changed.
        (0..stack.bytes.len() as u64)
            .all(|at| unsafe { ((stack.base() + at) as *const u8).read_volatile() } == FILL)
    };
    let params = |flags, restorer| SigDeliveryParams {
        handler: 0x0040_2000,
        restorer,
        signum: 10,
        flags,
        altstack_sp: stack.base(),
        altstack_size: stack.bytes.len() as u64,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };
    // The three layouts, and the first of them on the alternate stack.
    let layouts = [
        params(SA_SIGINFO, 0x0040_3000),
        params(0, 0),
        params(SA_ONSTACK, 0),
        params(SA_SIGINFO | SA_ONSTACK, 0x0040_3000),
    ];
    for params in &layouts {
        let mut frame = smoke_signal_trap_frame(RIP, stack.top());
        let delivered = X86TrapContext::from_int80(&mut frame).deliver_signal(params);
        if delivered || frame.rip != RIP || frame.rsp != stack.top() {
            return TestResult::Fail("a signal frame was built outside user memory");
        }
        if !intact(&stack) {
            return TestResult::Fail("a refused signal frame was written outside user memory");
        }
    }
    // Nor is it the FPU state's address that has the frame below refused.
    let fpstate = 1024 - narf_arch::x86_64::sigframe::UCONTEXT_BYTES as usize
        + narf_arch::x86_64::sigframe::MCONTEXT_OFFSET as usize
        + core::mem::offset_of!(McContext, fpstate);
    stack.bytes[fpstate..fpstate + 8].fill(0);
    for is_rt in [true, false] {
        let mut frame = smoke_signal_trap_frame(RIP, stack.top());
        let mut ctx = X86TrapContext::from_int80(&mut frame);
        // SAFETY: a synthetic trap frame; the address may be anything.
        let restored = unsafe { perform_sigreturn(&mut ctx, stack.base() + 1024, is_rt) };
        if restored || frame.rip != RIP {
            return TestResult::Fail("sigreturn read a frame outside user memory");
        }
    }
    let mut word = [0u8; 8];
    // SAFETY: the address may be anything.
    if unsafe { narf_userspace::signal_frame::read_bytes(stack.base(), &mut word) } {
        return TestResult::Fail("sigreturn would read FPU state outside user memory");
    }
    // At the end of the address space a frame does not go on at its start.
    let top: u64 = 0xb0; // of the alternate stack
    for (params, rsp) in [(&layouts[0], 0x3c0), (&layouts[2], 0)] {
        let params = SigDeliveryParams {
            altstack_sp: top.wrapping_sub(0x800),
            altstack_size: 0x800,
            ..*params
        };
        let mut frame = smoke_signal_trap_frame(RIP, rsp);
        if X86TrapContext::from_int80(&mut frame).deliver_signal(&params) {
            return TestResult::Fail("a signal frame wrapped around the address space");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_signal_frame_stays_in_user_memory
);

/// SA_RESTART cleared: even on a restartable syscall, the saved
/// RIP must NOT be rewound — the syscall returns EINTR and the
/// next instruction after `int 0x80` runs on handler return.
fn smoke_x86_64_sa_restart_clear_does_not_rewind() -> TestResult {
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let stack = SmokeStack::new();
    const POST_TRAP_RIP: u64 = 0x1234_5678_9ABC_DE56;
    let mut frame = smoke_signal_trap_frame(POST_TRAP_RIP, stack.top());

    let params = SigDeliveryParams {
        handler: 0xABCD,
        restorer: 0,
        signum: 11,
        flags: 0, // no SA_RESTART
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: true,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };

    let mut ctx = X86TrapContext::from_int80(&mut frame);
    let _ = ctx.deliver_signal(&params);
    let new_rsp = frame.rsp;
    // Wave-79: minimal-push layout — saved RIP at new_rsp + 0.
    // SAFETY: see SA_RESTART smoke.
    let saved_rip = unsafe { core::ptr::read_volatile(new_rsp as *const u64) };
    if saved_rip != POST_TRAP_RIP {
        return TestResult::Fail("saved RIP rewound despite SA_RESTART clear");
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_sa_restart_clear_does_not_rewind
);

/// SA_RESTART set but restartable_syscall false (non-restartable
/// syscall like nanosleep/poll/sigtimedwait): the arch must NOT
/// rewind RIP regardless of the flag — POSIX-2017 §2.4 says the
/// timeout family observes the abbreviated wait, not auto-restart.
fn smoke_x86_64_sa_restart_non_restartable_syscall() -> TestResult {
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let stack = SmokeStack::new();
    const POST_TRAP_RIP: u64 = 0xFEEDFACE_C0DEBABE;
    let mut frame = smoke_signal_trap_frame(POST_TRAP_RIP, stack.top());

    let params = SigDeliveryParams {
        handler: 0xABCD,
        restorer: 0,
        signum: 14,
        flags: SA_RESTART,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: false, // e.g. nanosleep — never restarts
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };

    let mut ctx = X86TrapContext::from_int80(&mut frame);
    let _ = ctx.deliver_signal(&params);
    let new_rsp = frame.rsp;
    // Wave-79: minimal-push layout — saved RIP at new_rsp + 0.
    // SAFETY: see SA_RESTART smoke.
    let saved_rip = unsafe { core::ptr::read_volatile(new_rsp as *const u64) };
    if saved_rip != POST_TRAP_RIP {
        return TestResult::Fail("saved RIP rewound for a non-restartable syscall");
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_sa_restart_non_restartable_syscall
);

/// SA_ONSTACK with a valid altstack: the arch must lay the
/// sigframe at the TOP of the altstack (`sp + size - frame_size`),
/// not at the user RSP.
fn smoke_x86_64_sa_onstack_uses_altstack_top() -> TestResult {
    // Two separate scratch regions so we can prove the frame
    // landed in the altstack, not the user stack.
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let user_stack = SmokeStack::new();
    let altstack = SmokeStack::new();
    let mut frame = smoke_signal_trap_frame(0xDEAD_F00D, user_stack.top());

    let params = SigDeliveryParams {
        handler: 0xBABEFACE,
        restorer: 0,
        signum: 12,
        flags: SA_ONSTACK,
        altstack_sp: altstack.base(),
        altstack_size: altstack.bytes.len() as u64,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };

    let mut ctx = X86TrapContext::from_int80(&mut frame);
    let ok = ctx.deliver_signal(&params);
    if !ok {
        return TestResult::Fail("deliver_signal returned false");
    }

    // frame.rsp must point inside the altstack region.
    let alt_lo = altstack.base();
    let alt_hi = altstack.base() + altstack.bytes.len() as u64;
    if frame.rsp < alt_lo || frame.rsp >= alt_hi {
        return TestResult::Fail("sigframe rsp not within altstack range");
    }
    // It also must NOT be inside the user stack.
    let user_lo = user_stack.base();
    let user_hi = user_stack.base() + user_stack.bytes.len() as u64;
    if frame.rsp >= user_lo && frame.rsp < user_hi {
        return TestResult::Fail("sigframe leaked onto user stack");
    }
    TestResult::Pass
}
kernel_test_in!("frame/x86_64", smoke_x86_64_sa_onstack_uses_altstack_top);

/// An `SA_SIGINFO` frame must use Linux's `struct rt_sigframe` order
/// (`arch/x86/include/asm/sigframe.h`): `pretcode`, then the kernel
/// `struct ucontext`, then `struct siginfo`, with the FPU/xstate area
/// carved ABOVE the frame (`get_sigframe` → `fpu__alloc_mathframe`) and
/// 64-byte aligned.
///
/// The order is ABI that userspace leans on: glibc's `ucontext_t` is larger
/// than the kernel's `struct ucontext` (0x3c8 vs 0x130 bytes on x86_64), and
/// handlers routinely copy `sizeof(ucontext_t)` from the `uc` pointer they
/// were given (Firefox's crash/exception handler does). On Linux that read
/// stays inside the frame because siginfo and the xstate area follow `uc`.
/// NARF put siginfo BELOW `uc` and only a 512-byte FXSAVE area above it, so
/// on a 16 KiB `sigaltstack` the copy ran 0x98 bytes past the stack top,
/// faulted with SEGV_ACCERR inside the handler, and the re-entered handler
/// self-deadlocked on the lock its first instance held.
fn smoke_x86_64_rt_sigframe_linux_layout() -> TestResult {
    /// `sizeof(struct ucontext)` in the kernel UAPI (uc_flags, uc_link,
    /// uc_stack, uc_mcontext, uc_sigmask).
    const KERNEL_UCONTEXT_BYTES: u64 = 304;
    /// glibc `sizeof(ucontext_t)` on x86_64.
    const GLIBC_UCONTEXT_T_BYTES: u64 = 0x3c8;
    const SIGINFO_BYTES: u64 = 128;

    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let user_stack = SmokeStack::new();
    let altstack = SmokeStack::new();
    let mut frame = smoke_signal_trap_frame(0xDEAD_F00D, user_stack.top());
    let params = SigDeliveryParams {
        handler: 0xBABE_FACE,
        restorer: 0x4000_1000,
        signum: 11,
        flags: SA_SIGINFO | SA_ONSTACK,
        altstack_sp: altstack.base(),
        altstack_size: altstack.bytes.len() as u64,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 2,
        si_addr: 0x1234_5000,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };
    let mut ctx = X86TrapContext::from_int80(&mut frame);
    if !ctx.deliver_signal(&params) {
        return TestResult::Fail("deliver_signal returned false");
    }
    let alt_hi = altstack.base() + altstack.bytes.len() as u64;
    let info = frame.rsi;
    let uc = frame.rdx;
    if uc != frame.rsp + 8 {
        return TestResult::Fail("ucontext is not at rt_sigframe+8 (right after pretcode)");
    }
    if info != uc + KERNEL_UCONTEXT_BYTES {
        return TestResult::Fail("siginfo does not follow the kernel struct ucontext");
    }
    if uc + GLIBC_UCONTEXT_T_BYTES > alt_hi {
        return TestResult::Fail("a sizeof(ucontext_t) read from uc runs past the stack top");
    }
    let fpstate_off =
        core::mem::offset_of!(UContext, uc_mcontext) + core::mem::offset_of!(McContext, fpstate);
    // SAFETY: `uc` points into `altstack`, written by deliver_signal above.
    let fpstate = unsafe { ((uc + fpstate_off as u64) as *const u64).read_unaligned() };
    if fpstate & 63 != 0 {
        return TestResult::Fail("fpstate area not 64-byte aligned");
    }
    if fpstate < info + SIGINFO_BYTES {
        return TestResult::Fail("fpstate area is not above the rt_sigframe");
    }
    if fpstate >= alt_hi {
        return TestResult::Fail("fpstate area is outside the selected stack");
    }
    TestResult::Pass
}
kernel_test_in!("frame/x86_64", smoke_x86_64_rt_sigframe_linux_layout);

/// SA_ONSTACK set but no altstack installed (`altstack_sp = 0`):
/// the arch must fall back to the user RSP path — Linux spec
/// behaviour (`sigsp` returns the regular sp when no altstack
/// is configured).
fn smoke_x86_64_sa_onstack_no_altstack_falls_back() -> TestResult {
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let user_stack = SmokeStack::new();
    let mut frame = smoke_signal_trap_frame(0xDEAD_F00D, user_stack.top());

    let params = SigDeliveryParams {
        handler: 0xBABEFACE,
        restorer: 0,
        signum: 12,
        flags: SA_ONSTACK,
        altstack_sp: 0, // no altstack
        altstack_size: 0,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };

    let mut ctx = X86TrapContext::from_int80(&mut frame);
    let _ = ctx.deliver_signal(&params);

    // frame.rsp must land inside the user-stack buffer (below the
    // top, above the bottom — the arch lays the frame at
    // top - SYSV_RED_ZONE - frame_size).
    let user_lo = user_stack.base();
    let user_hi = user_stack.base() + user_stack.bytes.len() as u64;
    if frame.rsp < user_lo || frame.rsp >= user_hi {
        return TestResult::Fail("frame rsp did not fall back to user stack");
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_sa_onstack_no_altstack_falls_back
);

/// SA_SIGINFO: the 3-arg handler observes RDI = signum,
/// RSI = &siginfo, RDX = &ucontext. The siginfo and ucontext are
/// laid out at known offsets relative to the frame base so the
/// trampoline (which is libc-side) can walk them.
fn smoke_x86_64_sa_siginfo_sets_three_args() -> TestResult {
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let stack = SmokeStack::new();
    let mut frame = smoke_signal_trap_frame(0xDEAD_F00D, stack.top());

    let params = SigDeliveryParams {
        handler: 0xCAFE_F00D,
        restorer: 0,
        signum: 11, // SIGSEGV
        flags: SA_SIGINFO,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 2, // SEGV_ACCERR
        si_addr: 0xBAD_AAAA,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };

    let mut ctx = X86TrapContext::from_int80(&mut frame);
    let ok = ctx.deliver_signal(&params);
    if !ok {
        return TestResult::Fail("deliver_signal returned false");
    }

    // RDI = signum.
    if frame.rdi != 11 {
        return TestResult::Fail("RDI != signum");
    }
    // Linux `rt_sigframe`: RDX = &ucontext at rsp + 8 (right after
    // pretcode), RSI = &siginfo directly after the 304-byte ucontext.
    let ucontext_vaddr = frame.rsp + 8;
    if frame.rdx != ucontext_vaddr {
        return TestResult::Fail("RDX != &ucontext (rsp + 8)");
    }
    if frame.rsi != ucontext_vaddr + narf_arch::x86_64::sigframe::UCONTEXT_BYTES {
        return TestResult::Fail("RSI != &siginfo (ucontext + 304)");
    }
    let siginfo_vaddr = frame.rsi;
    if frame.rip != 0xCAFE_F00D {
        return TestResult::Fail("RIP != handler");
    }

    // siginfo prefix bytes should be readable + match.
    // SAFETY: the arch just wrote a 128-B siginfo there; reading
    // back from a kernel-resident buffer is sound.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        let signo = (siginfo_vaddr as *const i32).read_unaligned();
        let errno = ((siginfo_vaddr + 4) as *const i32).read_unaligned();
        let code = ((siginfo_vaddr + 8) as *const i32).read_unaligned();
        let addr = ((siginfo_vaddr + 16) as *const u64).read_unaligned();
        if signo != 11 {
            return TestResult::Fail("siginfo.si_signo mismatch");
        }
        if errno != 0 {
            return TestResult::Fail("siginfo.si_errno != 0");
        }
        if code != 2 {
            return TestResult::Fail("siginfo.si_code mismatch");
        }
        if addr != 0xBAD_AAAA {
            return TestResult::Fail("siginfo.si_addr mismatch");
        }
    }

    // ucontext.uc_mcontext.rip must hold the saved post-trap RIP
    // (no SA_RESTART rewind for this smoke). Offset from
    // ucontext_vaddr is offset_of!(UContext, uc_mcontext) +
    // offset_of!(McContext, rip).
    let mcontext_rip_offset =
        core::mem::offset_of!(UContext, uc_mcontext) + core::mem::offset_of!(McContext, rip);
    let saved_rip =
        // SAFETY: same justification as siginfo read.
        unsafe { ((ucontext_vaddr + mcontext_rip_offset as u64) as *const u64).read_unaligned() };
    if saved_rip != 0xDEAD_F00D {
        return TestResult::Fail("ucontext.uc_mcontext.rip != saved post-trap RIP");
    }
    TestResult::Pass
}
kernel_test_in!("frame/x86_64", smoke_x86_64_sa_siginfo_sets_three_args);

/// rt frames carry FPU state: `deliver_signal` FXSAVEs the live
/// register file into a 64-byte-aligned area carved above the frame
/// and publishes it via `mcontext.fpstate`; rt sigreturn FXRSTORs it
/// so a handler's XMM/MXCSR/x87 clobbers do not leak into the
/// interrupted context.
fn smoke_x86_64_rt_fpstate_saved_and_restored() -> TestResult {
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let stack = SmokeStack::new();
    let interrupted_rsp = stack.top();
    let mut frame = smoke_signal_trap_frame(0xDEAD_F00D, interrupted_rsp);

    // Plant a recognizable pattern in XMM6 — the "interrupted user
    // context" FPU state the frame must round-trip. Clear scheduler-owned TS
    // state first so this test cannot leave the software mirror stale.
    const XMM6_PATTERN: u64 = 0x5EED_F00D_CAFE_D00D;
    let _ = narf_scheduler::stackful::materialize_current_user_fpu();
    // SAFETY: CPL=0 with CR4.OSFXSR set; touches only XMM6.
    unsafe {
        core::arch::asm!(
            "movq xmm6, {0}",
            in(reg) XMM6_PATTERN,
            options(nostack, preserves_flags)
        );
    }

    let params = SigDeliveryParams {
        handler: 0xCAFE_F00D,
        restorer: 0,
        signum: 10,
        flags: SA_SIGINFO,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };
    let mut ctx = X86TrapContext::from_int80(&mut frame);
    if !ctx.deliver_signal(&params) {
        return TestResult::Fail("deliver_signal returned false");
    }

    // The written UContext must point at a live fpstate area: nonzero,
    // 64-byte aligned, wholly below the interrupted RSP's red zone.
    let uctx_vaddr = frame.rdx;
    if uctx_vaddr != frame.rsp + 8 {
        return TestResult::Fail("ucontext is not at rt_sigframe+8");
    }
    let fpstate_off =
        core::mem::offset_of!(UContext, uc_mcontext) + core::mem::offset_of!(McContext, fpstate);
    // SAFETY: the arch just wrote the UContext into the kernel-resident
    // smoke stack; reading it back from the same process is sound.
    // SAFETY: Valid memory or trusted environment
    let fpstate = unsafe { ((uctx_vaddr + fpstate_off as u64) as *const u64).read_unaligned() };
    if fpstate == 0 {
        return TestResult::Fail("mcontext.fpstate is 0 on an rt frame");
    }
    if fpstate & 63 != 0 {
        return TestResult::Fail("fpstate area not 64-byte aligned");
    }
    if fpstate + narf_arch::x86_64::sigframe::fp_bytes() > interrupted_rsp - 128 {
        return TestResult::Fail("fpstate area intrudes on the interrupted red zone");
    }
    // The saved image must hold the delivery-time XMM6 (FXSAVE64
    // layout: XMM registers start at byte 160, 16 bytes each).
    // SAFETY: fpstate points into the smoke stack, verified above.
    // SAFETY: Valid memory or trusted environment
    let saved_xmm6 = unsafe { ((fpstate + 160 + 6 * 16) as *const u64).read_unaligned() };
    if saved_xmm6 != XMM6_PATTERN {
        return TestResult::Fail("fpstate image does not hold delivery-time XMM6");
    }

    // "Handler body": clobber XMM6 (pcmpeqb xmm6, xmm6 = all-ones).
    // SAFETY: CPL=0, OSFXSR set, TS cleared at delivery; touches only XMM6.
    unsafe {
        core::arch::asm!("pcmpeqb xmm6, xmm6", options(nostack, preserves_flags));
    }

    // rt sigreturn: `sc_vaddr` is the siginfo address the handler got in
    // RSI (the restorer path derives the same value from RSP).
    let sc_vaddr = frame.rsi;
    let mut ctx = X86TrapContext::from_int80(&mut frame);
    // SAFETY: synthetic trap-handler context — the test-built frame is
    // the "live" trap frame, and sc_vaddr points at the rt frame the
    // arch itself laid out above.
    if !unsafe { perform_sigreturn(&mut ctx, sc_vaddr, true) } {
        return TestResult::Fail("perform_sigreturn returned false");
    }

    // XMM6 must be back to its delivery-time value.
    let restored: u64;
    // SAFETY: CPL=0 with CR4.OSFXSR set; reads only XMM6.
    unsafe {
        core::arch::asm!(
            "movq {0}, xmm6",
            out(reg) restored,
            options(nostack, preserves_flags)
        );
    }
    if restored != XMM6_PATTERN {
        return TestResult::Fail("sigreturn did not restore handler-clobbered XMM6");
    }
    TestResult::Pass
}
kernel_test_in!("frame/x86_64", smoke_x86_64_rt_fpstate_saved_and_restored);

/// The signal frame carries the full XSAVE state, not just FXSAVE: a
/// handler that clobbers the upper half of a YMM register must not leak it
/// into the interrupted code (an AVX `memcpy`, here AVX-512 in glibc).
/// Linux `copy_fpstate_to_sigframe` saves every enabled user feature.
fn smoke_x86_64_rt_frame_preserves_ymm_upper() -> TestResult {
    if !narf_arch::x86_64::xsave::caps().avx {
        return TestResult::Skip("no AVX");
    }
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let stack = SmokeStack::new();
    let mut frame = smoke_signal_trap_frame(0xDEAD_F00D, stack.top());
    let pattern: [u64; 4] = [1, 2, 0x0BAD_C0DE_0000_0003, 0x0BAD_C0DE_0000_0004];
    let _ = narf_scheduler::stackful::materialize_current_user_fpu();
    // SAFETY: CPL=0, AVX enabled in XCR0; touches only YMM7.
    unsafe {
        core::arch::asm!("vmovdqu ymm7, [{0}]", in(reg) pattern.as_ptr(), options(nostack, preserves_flags));
    }
    let params = SigDeliveryParams {
        handler: 0xCAFE_F00D,
        restorer: 0x4000_1000,
        signum: 10,
        flags: SA_SIGINFO,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };
    let mut ctx = X86TrapContext::from_int80(&mut frame);
    if !ctx.deliver_signal(&params) {
        return TestResult::Fail("deliver_signal returned false");
    }
    // "Handler": all-ones into YMM7, upper half included.
    // SAFETY: as above.
    unsafe {
        core::arch::asm!(
            "vpcmpeqb ymm7, ymm7, ymm7",
            options(nostack, preserves_flags)
        );
    }
    let sc_vaddr = frame.rsi;
    let mut ctx = X86TrapContext::from_int80(&mut frame);
    // SAFETY: synthetic trap context; sc_vaddr is the frame laid out above.
    if !unsafe { perform_sigreturn(&mut ctx, sc_vaddr, true) } {
        return TestResult::Fail("perform_sigreturn returned false");
    }
    let mut out = [0u64; 4];
    // SAFETY: as above; reads YMM7 into a local.
    unsafe {
        core::arch::asm!("vmovdqu [{0}], ymm7", in(reg) out.as_mut_ptr(), options(nostack, preserves_flags));
    }
    if out != pattern {
        return TestResult::Fail("sigreturn did not restore the YMM upper half");
    }
    TestResult::Pass
}
kernel_test_in!("frame/x86_64", smoke_x86_64_rt_frame_preserves_ymm_upper);

/// `rt_sigreturn` must refuse an xstate image whose header XRSTOR would
/// fault on (`validate_user_xstate_header`: XCOMP_BV != 0 is the compacted
/// format, never valid in a signal frame) — a bad frame, not a kernel #GP.
fn smoke_x86_64_sigreturn_rejects_bad_xstate_header() -> TestResult {
    if narf_arch::x86_64::xsave::caps().xcr0_supported == 0 {
        return TestResult::Skip("no XSAVE");
    }
    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let stack = SmokeStack::new();
    let mut frame = smoke_signal_trap_frame(0xDEAD_F00D, stack.top());
    let params = SigDeliveryParams {
        handler: 0xCAFE_F00D,
        restorer: 0x4000_1000,
        signum: 10,
        flags: SA_SIGINFO,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };
    let mut ctx = X86TrapContext::from_int80(&mut frame);
    if !ctx.deliver_signal(&params) {
        return TestResult::Fail("deliver_signal returned false");
    }
    let fpstate_off =
        core::mem::offset_of!(UContext, uc_mcontext) + core::mem::offset_of!(McContext, fpstate);
    // SAFETY: the frame was just written into the kernel-resident smoke stack.
    let fpstate = unsafe { ((frame.rdx + fpstate_off as u64) as *const u64).read_unaligned() };
    // Corrupt XCOMP_BV (xsave header at +512, second u64).
    // SAFETY: inside the frame's xstate area on the smoke stack.
    unsafe { ((fpstate + 520) as *mut u64).write_unaligned(1 << 63 | 3) };
    let sc_vaddr = frame.rsi;
    let mut ctx = X86TrapContext::from_int80(&mut frame);
    // SAFETY: synthetic trap context over the frame laid out above.
    if unsafe { perform_sigreturn(&mut ctx, sc_vaddr, true) } {
        return TestResult::Fail("sigreturn accepted a compacted-format xstate header");
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_sigreturn_rejects_bad_xstate_header
);

/// sigreturn restores the interrupted context's arithmetic RFLAGS
/// (CF/PF/AF/ZF/SF/OF) and DF from the frame — a signal landing
/// between a `cmp` and its branch must not misfire the branch, and
/// DF steers `rep movs` — while privileged bits (IF, AC, IOPL) from
/// user-controlled frame input stay under kernel control.
fn smoke_x86_64_sigreturn_restores_arithmetic_rflags() -> TestResult {
    const ZF: u64 = 1 << 6;
    const IF: u64 = 1 << 9;
    const DF: u64 = 1 << 10;
    const AC: u64 = 1 << 18;
    const IOPL: u64 = 3 << 12;

    let _on_kernel_stack = narf_userspace::signal_frame::allow_kernel_stack();
    let stack = SmokeStack::new();
    let mut frame = smoke_signal_trap_frame(0xDEAD_F00D, stack.top());

    let params = SigDeliveryParams {
        handler: 0xCAFE_F00D,
        restorer: 0,
        signum: 10,
        flags: SA_SIGINFO,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: false,
        prerewound_syscall: false,
        si_raw: None,
        si_code: 0,
        si_addr: 0,
        si_value: 0,
        si_pid: 0,
        si_uid: 0,
    };
    let mut ctx = X86TrapContext::from_int80(&mut frame);
    if !ctx.deliver_signal(&params) {
        return TestResult::Fail("deliver_signal returned false");
    }

    // Rewrite the saved mcontext rflags the way user code can: the
    // flags the interrupted context depends on, alongside privileged
    // bits sigreturn must not take from it, and with interrupts off.
    let uctx_vaddr = frame.rdx;
    let rflags_vaddr = uctx_vaddr
        + (core::mem::offset_of!(UContext, uc_mcontext) + core::mem::offset_of!(McContext, rflags))
            as u64;
    // SAFETY: rewrites one field of the UContext the arch just wrote
    // into the kernel-resident smoke stack.
    // SAFETY: Valid memory or trusted environment
    unsafe { (rflags_vaddr as *mut u64).write_unaligned(0x2 | ZF | DF | AC | IOPL) };

    let sc_vaddr = frame.rsi;
    let mut ctx = X86TrapContext::from_int80(&mut frame);
    // SAFETY: as in the fpstate smoke — synthetic trap-handler context
    // over the frame the arch laid out.
    if !unsafe { perform_sigreturn(&mut ctx, sc_vaddr, true) } {
        return TestResult::Fail("perform_sigreturn returned false");
    }

    if frame.rflags & ZF == 0 {
        return TestResult::Fail("sigreturn dropped ZF");
    }
    if frame.rflags & DF == 0 {
        return TestResult::Fail("sigreturn dropped DF");
    }
    if frame.rflags & AC != 0 {
        return TestResult::Fail("sigreturn let user frame input set AC");
    }
    if frame.rflags & IOPL != 0 {
        return TestResult::Fail("sigreturn let user frame input raise IOPL");
    }
    if frame.rflags & IF == 0 {
        return TestResult::Fail("sigreturn let user frame input turn interrupts off");
    }
    TestResult::Pass
}
kernel_test_in!(
    "frame/x86_64",
    smoke_x86_64_sigreturn_restores_arithmetic_rflags
);

#[cfg(feature = "kernel-test")]
fn smoke_scheduler_return_excludes_ist_exceptions() -> TestResult {
    for vector in [2, 8, 18, 29] {
        if scheduler_user_return_allowed(0x23, vector) {
            return TestResult::Fail("IST exception allowed to suspend its shared stack");
        }
    }
    for vector in [0, 1, 7, 14, 32, 128, 0xf0] {
        if !scheduler_user_return_allowed(0x23, vector)
            || scheduler_user_return_allowed(0x08, vector)
        {
            return TestResult::Fail("ordinary user return or kernel continuation misclassified");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "frame/x86_64",
    smoke_scheduler_return_excludes_ist_exceptions
);

/// #1303: `common_trap` must clear EFLAGS.AC before the Rust handler
/// runs, so a trap taken inside a STAC/CLAC window never lets the
/// handler touch user pages with SMAP enforcement off.
///
/// Exercises the real entry path: arms the trap-entry AC observation,
/// masks IRQs so no other trap can consume it, then faults inside
/// `copy_user_guarded`'s own STAC window on a deliberately unmapped
/// user address. The #PF enters through `common_trap`; the probe
/// fixup returns the copy to its recovery label with `Err`, and the
/// test asserts the handler observed AC clear. Without the `clac`
/// in `common_trap` the handler observes AC set and this fails.
///
/// The interrupted window itself is untouched: `iretq` restores the
/// saved RFLAGS (AC set) and the copy's recovery label sits before
/// its own `clac`, so the faulting copy still closes its window.
#[cfg(feature = "kernel-test")]
fn smoke_trap_entry_clears_ac() -> TestResult {
    use narf_arch::x86_64::smap;

    if !smap::supported() {
        return TestResult::Skip("SMAP not advertised by CPUID");
    }
    let was_enabled = smap::is_enabled();
    // SAFETY: SMAP supported; CR4 toggle benign at CPL=0.
    unsafe {
        smap::enable();
    }
    if !smap::is_enabled() {
        return TestResult::Fail("CR4.SMAP did not stick after enable()");
    }
    let result = trap_entry_ac_after_guarded_fault();
    if !was_enabled {
        // SAFETY: restore prior CR4 state for tests-only.
        unsafe {
            smap::disable_for_test();
        }
    }
    result
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("frame/x86_64", smoke_trap_entry_clears_ac);

/// Arm the #1303 trap-entry AC observation, then fault inside a
/// `copy_user_guarded` STAC window on an unmapped user address and
/// report whether the trap handler ran with EFLAGS.AC set. IRQs stay
/// masked from arming to the fault so no other trap can consume the
/// one-shot observation first.
#[cfg(feature = "kernel-test")]
fn trap_entry_ac_after_guarded_fault() -> TestResult {
    use core::arch::asm;
    use core::sync::atomic::Ordering;
    use narf_arch::x86_64::smap;

    // Save IF, then CLI: the observation is one-shot, so a timer IRQ
    // landing between arming and the fault would consume it.
    let saved_rflags: u64;
    // SAFETY: pushfq/pop/cli are always legal at CPL=0. Not `nostack`
    // (pushfq uses the stack); not `preserves_flags` (cli clears IF).
    unsafe {
        asm!("pushfq", "pop {f}", "cli", f = out(reg) saved_rflags);
    }
    TRAP_ENTRY_AC_OBSERVE_ARMED.store(true, Ordering::Relaxed);
    TRAP_ENTRY_AC_OBSERVED_SET.store(false, Ordering::Relaxed);
    let mut dst = [0u8; 1];
    // SAFETY: `0x1000` is a deliberately unmapped user address;
    // `copy_user_guarded` accepts an arbitrary/faulting user-side
    // pointer by design and returns `Err` via the probe fixup.
    let copied = unsafe { smap::copy_user_guarded(dst.as_mut_ptr(), 0x1000 as *const u8, 1) };
    // Restore IF exactly as found.
    if saved_rflags & (1 << 9) != 0 {
        // SAFETY: re-enabling interrupts we disabled above.
        unsafe {
            asm!("sti", options(nostack));
        }
    }
    if copied.is_ok() {
        return TestResult::Fail("guarded copy from unmapped 0x1000 unexpectedly succeeded");
    }
    if TRAP_ENTRY_AC_OBSERVE_ARMED.load(Ordering::Relaxed) {
        return TestResult::Fail("no trap fired inside the guarded copy window");
    }
    if TRAP_ENTRY_AC_OBSERVED_SET.load(Ordering::Relaxed) {
        return TestResult::Fail("trap handler ran with EFLAGS.AC set (common_trap did not clac)");
    }
    TestResult::Pass
}
