# time — Specification

> Status: **v1.0** (Stage 4 design lock). v0.1 outlined the
> wall-clock + monotonic surfaces; v1.0 locks the per-CPU
> timekeeper snapshot, the non-invariant-TSC policy, per-domain
> time semantics, leap-smear, and ABI versioning.

## 1. Purpose & scope

**Owns:**

- **Monotonic clock** — never-decreasing, unaffected by wall-clock
  adjustments, single source of truth for deadlines and benchmarks.
- **Wall clock** — human calendar time, derived from firmware RTC at
  boot and optionally disciplined by NTP/PTP post-Stage-4.
- **Clocksource** — the trait abstracting a raw counting source (TSC,
  `CNTPCT_EL0`, HPET).
- **Clockevent** — the trait abstracting a programmable next-tick
  source (TSC-deadline, LAPIC-timer, Generic Timer compare).
- **High-resolution timers (hrtimers)** — one-shot timers expressed in
  absolute monotonic nanoseconds; the primitive scheduler deadlines
  and `async` `sleep_until` build on.
- **Timer wheel** — coarse timeout bookkeeping for bulk short timers
  where hrtimer precision isn't worth the priority-queue cost.
- **SMP synchronisation** — per-CPU TSC/`CNTPCT` skew detection and
  correction at boot; steady-state offset tracking.

**Does NOT own:**

- Scheduling policy (uses deadlines from here; `scheduler/`).
- Tracing timestamp embedding (uses monotonic ns from here;
  `tracing/`).
- RTC driver (a chip driver under `drivers/`, consumed here).

## 2. Assumptions

- `arch/` exposes counter reads (`rdtsc` / `rdtscp` on x86_64;
  `CNTPCT_EL0` on aarch64), frequency calibration, and an "arm next
  interrupt" primitive.
- `interrupts/` can route a per-CPU timer IRQ into this subsystem.
- `boot/` hands us the firmware wall-clock seed (via ACPI/RTC or
  devicetree) and the calibrated counter frequency where available.

## 3. Public interface

`phc::HardwareClock` supplies device read/set, offset/frequency adjustment,
current frequency and maximum adjustment. A registered clock is shared memory
(`narf_lib::sync::shared_arc`), as is the event queue that a reader subscribes
and the driver's interrupt fills. `phc::register/get/unregister/indices`
manage retained clock references without invoking driver operations under the
registry lock. Removing an index does not redirect an already-open reference
to a subsequently registered clock. Device drivers own register locking,
clock continuity over reset and rejection after removal. PHCs are separate
from the system wall/monotonic clocks; syscall authority is checked by userspace.

PHC auxiliary functions mirror Linux `struct ptp_clock_info` (every method
has a default, so existing clocks are unchanged):

- `adjfine(scaled_ppm)` — frequency in `timex.freq` units; the default
  maps onto `adjust(0, scaled_ppm * 1000 / 65536)`.
  `scaled_ppm_to_ppb` is Linux's conversion.
- `phc::clock_adjtime(&dyn HardwareClock, &mut PhcTimex) -> Result<(),
  errno>` is Linux `ptp_clock_adjtime`; `PhcTimex` carries the timex
  `modes`, `offset`, `freq`, `time.tv_sec` and `time.tv_usec`
  (`ADJ_OFFSET`, `ADJ_FREQUENCY`, `ADJ_SETOFFSET`, `ADJ_NANO` are
  exported). `ADJ_SETOFFSET` first: a sub-second part of a second or more
  (µs unless `ADJ_NANO`) or an offset that leaves now + offset outside
  `timespec64_valid_settod` is -EINVAL, else `adjust(delta,
  frequency_ppb())` (the frequency is kept, as `ops->adjtime` keeps it).
  Else `ADJ_FREQUENCY`: a `freq` whose `(1 + freq) * 125` overflows or
  whose `scaled_ppm_to_ppb` exceeds `±max_adjust_ppb()` is -ERANGE (the
  driver is not called), else `adjfine(freq)`, and on success `freq` is
  the registry's dialed frequency (`ptp->dialed_frequency`). Else
  `ADJ_OFFSET`: without `max_phase_adj()` (`adjphase` / `getmaxphase`,
  default `None`) -EOPNOTSUPP; with it the `s32` offset (µs × 1000 unless
  `ADJ_NANO`, `s32` arithmetic) beyond `±max_phase_adj` is -ERANGE, else
  `adjphase(offset)`. Modes 0 return the dialed frequency exactly as last
  set (0 at registration) in `freq`; any other modes are -EOPNOTSUPP.
  Other mode bits are ignored, as in Linux. `ClockHandle::adjtime(&mut
  PhcTimex)` runs it against the handle's registry state (kept while the
  descriptor is open); the free `clock_adjtime` finds a registered clock's
  state by pointer and gives an unknown clock a zero dialed frequency.
  GETCAPS reports `adjust_phase` / `max_phase_adj` (`ClockCaps`). The
  userspace `clock_adjtime` handler for dynamic clock ids applies
  `pc_clock_adjtime`'s writable-descriptor check (-EACCES for modes ≠ 0;
  no capability check, as Linux), calls it on the fd's `ClockHandle`
  (`FileOps::ptp_clock`), and copies the timex back with only `freq`
  updated.
- Capabilities `n_ext_ts()`, `n_per_out()`, `pps()`,
  `supported_extts_flags()`, `supported_perout_flags()`, the initial pin
  table `pin_config() -> Vec<PinDesc>` (`n_pins` = its length; the registry
  owns the live table), `enable(&ClockRequest, on)` for
  `ClockRequest::{ExtTs {index, flags}, PerOut(PerOutRequest {index, flags,
  start|phase, period, on}), Pps}`, and `verify(pin, func, chan)`.
- `phc::open(index) -> ClockHandle` binds a descriptor to the clock and its
  registry state: `caps()`, `extts_request(v2, index, flags, rsv)`,
  `perout_request(v2, request, rsv_nonzero)`, `enable_pps(on)`,
  `pin_get(pin)`, `pin_set(pin, func, chan)` port `ptp_chardev.c`
  (`ptp_extts_request` flag/strictness rules, `ptp_perout_request` v1/v2
  and duty-cycle/phase -ERANGE checks, `ptp_set_pinfunc` holder hand-over
  with `verify` refusal → -EOPNOTSUPP), and `subscribe()` returns a
  per-descriptor `EventQueue` (`ptp_open`; channel mask
  `mask_clear_all` / `mask_enable`, 127 queued events, oldest dropped).
- Drivers report events with `phc::clock_event(index, ClockEvent::{ExtTs
  {index, timestamp_ns}, ExtOff {index, offset_ns}, Pps})`
  (`ptp_clock_event`); `unregister` marks queues defunct and wakes readers.

`/dev/ptpN` (filesystem `devfs_ptp`) serves GETCAPS(2) with the aux counts,
EXTTS_REQUEST(2), PEROUT_REQUEST(2), ENABLE_PPS(2) (CAP_SYS_TIME),
PIN_GETFUNC(2), PIN_SETFUNC(2), MASK_CLEAR_ALL, MASK_EN_SINGLE and a
blocking `read(2)` of `struct ptp_extts_event`s; mutating requests need a
writable descriptor (`IoctlContext::writable`, -EACCES). There is no PPS
subsystem: PPS events are accepted and dropped.


### 3.1 Clocks

```rust
pub struct Instant(u64);                  // monotonic ns since boot
pub struct WallTime { sec: i64, nsec: u32 } // calendar

pub fn now_monotonic() -> Instant;        // smeared (user-facing surface)
pub fn now_monotonic_raw() -> Instant;    // unsmeared TAI; internal only
pub fn now_wall() -> WallTime;
pub fn monotonic_resolution() -> u64;     // ns per tick of the underlying counter
```

**Smeared vs. raw monotonic.** `now_monotonic()` is the user-facing
clock and is subject to leap-smear during a smear window (see §3.5).
`now_monotonic_raw()` is the unsmeared TAI counter and is reserved
for callers that need tighter than 11.6 ppm frequency stability:
`scheduler/` deadline enforcement, `rcu/` sleepable timeouts,
`crypto/` reseed cadence. Userland never sees `_raw`.

- **`Instant` is the canonical type for durations.** Subtraction
  yields `Duration` (ns). No wrap-around concerns inside NARF's
  lifetime (64-bit ns = ~584 years).
- **Wall clock is advisory only.** Never used for scheduling,
  timeouts, or security decisions.

On x86_64, `calibrate_clocks_with_source()` establishes both directions of
the fixed-point counter conversion, including when it reuses an arch-cached
TSC frequency. Before calibration, `cycles_to_ns` and `ns_to_cycles` use an
identity fallback; hardware minimum delays and timeouts must not treat it as
wall time (a >1 GHz TSC makes such waits too short).

On AMD Family 17h+ the `MSR_AMD_PSTATE_DEF_0` decode is only the early
estimate (the P0 multiple of a nominal 100 MHz reference; a 4700 MHz P0 is
a 4691.189 MHz TSC on the 7600X it was found on).
`amd_tsc_hz(pstate0_hz, hpet::refine_tsc_hz)` refines it as Linux's
`tsc_refine_calibration_work` does: `hpet::refine_tsc_hz(early_hz)` measures
the TSC against the HPET singleton over 100 ms with a `tsc_khz >> 5`
reference-read bracket, and a result within 1% of the estimate is the rate
(`CalibrationSource::AmdPstate0Hpet`, "amd-pstate0+hpet"); otherwise, or
without an HPET, the estimate stays (`AmdPstate0`). The rate is final once
chosen: `monotonic_ns` is the TSC scaled by it (and by NTP), so it is never
replaced after boot, and a caller that calibrates before `hpet::init` (the
amdgpu firmware handoff) caches the unrefined estimate.

`hpet::calibrate_tsc_at(mapped_base)` is an unsafe x86_64 boot-only
measurement for callers running before timer installation. The caller owns
an uncached HPET mapping exclusively. It enables and samples a 64-bit main
counter without publishing the singleton, changing the physical-base override
or programming comparators. Both this path and singleton calibration bound
counter reads and return unavailable for a stopped counter or invalid ratio.
Each end of an HPET calibration window is a Linux `tsc_read_refs` sample:
the HPET read sits between two TSC reads, the later one is the TSC end of
the window, and a pair `TSC_DEFAULT_THRESHOLD` (0x20000) cycles or more
apart — an SMI or NMI between the HPET latch and the TSC read — is retried,
at most `MAX_RETRIES` (5) times before the measurement is unavailable.

`hpet::init` takes exclusive boot ownership: it disables inherited comparator
interrupts and legacy replacement routing, acknowledges all channel latches,
and enables the main counter without resetting its value. Calibration alone
does not perform this takeover. `hpet::resume` repeats it after a sleep that
reset the HPET and starts the counter from zero (`hpet_resume_counter`). `arm_oneshot_msi_checked(n, address, data,
deadline_ticks)` programs an FSB-capable comparator for edge MSI delivery to an
already-installed LAPIC handler. It shares the IOAPIC one-shot minimum-distance
and wrap checks (`Expired` requires a later retry), and rejects unsupported
comparators before modifying registers. Comparator ownership and the MSI
destination remain the unsafe caller's responsibility.

### 3.2 Timers

```rust
pub struct Deadline(Instant);
pub const DEFAULT_TIMER_SLACK_NS: u64 = 50_000;          // init_task.timer_slack_ns
pub fn sleep_until(d: Deadline) -> SleepUntil;           // hrtimer, default slack
pub fn sleep(dur: Duration)      -> SleepUntil;          // fsleep
pub fn sleep_ns(ns: u64)         -> SleepUntil;          // fsleep
pub fn sleep_us(us: u64)         -> SleepUntil;          // fsleep
pub fn sleep_ms(ms: u64)         -> SleepUntil;          // msleep (wheel)
pub fn sleep_cycles(cycles: u64) -> SleepUntil;          // fsleep of the duration
pub fn fsleep(us: u64) -> SleepUntil;                    // fsleep_ns(us * 1000)
pub fn usleep_range(min_us: u64, max_us: u64) -> SleepUntil;
pub fn msleep(ms: u64) -> SleepUntil;
pub fn schedule_hrtimeout_range(d: Deadline, delta_ns: u64) -> SleepUntil;
pub fn sleep_jiffies(j: u64) -> SleepUntil;              // schedule_timeout
pub fn sleep_until_jiffies(expires: u64, flags: u32) -> SleepUntil; // TIMER_DEFERRABLE ok
impl SleepUntil {
    pub fn new(i: Instant) -> Self;                      // hrtimer, DEFAULT_TIMER_SLACK_NS
    pub fn exact(i: Instant) -> Self;                    // schedule_hrtimeout (0 slack)
    pub fn range(i: Instant, delta_ns: u64) -> Self;     // schedule_hrtimeout_range
    pub fn coarse(i: Instant) -> Self;                   // msleep / schedule_timeout
    pub fn wheel(i: Instant, flags: u32) -> Self;
}
pub fn timeout<F: Future>(d: Deadline, f: F) -> Timeout<F>; // wheel (wait_event_timeout)

pub struct Timer;
pub fn timer_oneshot(d: Deadline, cb: TimerCb, cap: &Cap<Timer, Arm>) -> Timer;
pub fn timer_cancel(t: Timer);

/// Returns the soonest pending deadline on this CPU, or `None` if
/// no timer is armed. **O(1) with bounded worst-case latency**: the
/// implementation maintains a per-CPU "next deadline" cache updated
/// on every `timer_oneshot` / `timer_cancel`, so the read is one
/// pointer chase. Required by `power/` §3.1 to choose a C-state
/// without exceeding the C-state's entry latency budget.
pub fn next_deadline() -> Option<Instant>;
```

- Timer and slack follow Linux (`kernel/time/sleep_timeout.c`,
  `include/linux/delay.h`): duration sleeps (`sleep_ns`/`_us`/`sleep`/
  `sleep_cycles`) are `fsleep` — below `USLEEP_RANGE_UPPER_BOUND`
  (`TICK_NSEC << 2` = 4 ms) an hrtimer with 25 % slack
  (`usleep_range(us, us + us/4)`), from there `msleep` of the delay rounded
  up to whole ms (the wheel, at most 12.5 % late past level 0). Absolute
  sleeps (`sleep_until`, `SleepUntil::new`) take the default task slack
  (50 µs, `init_task.timer_slack_ns`, as `hrtimer_nanosleep` and poll/futex
  timeouts take `current->timer_slack_ns`). `SleepUntil::exact` is
  `schedule_hrtimeout` (0 slack) for waits whose deadline is the point.
  `timeout` and `msleep` sleep on the wheel (`schedule_timeout`). Linux
  busy-waits (`udelay`) under 10 µs; an async task yields on an hrtimer
  range instead. Slack only lengthens a sleep.
- Each constructor records its caller (`#[track_caller]`) as the timer's arm
  site; the hrtimer sleeper and the wheel timeout also record the arming
  task (`hrtimer::set_current_task_hook`). `/proc/timer_list` prints both
  (one pointer and one task id stored per arm, nothing per expiry).
- `sleep*` return the `SleepUntil` future (an hrtimer sleeper, §3.2.1, or a
  wheel timeout, §3.2.2; self-wake fallback when no clockevent programmer is
  installed). Wall-time
  helpers convert
  through the calibrated ns→cycles scale, which is 1 cycle/ns until
  calibration; callers needing hardware-specified delays before frame's
  calibration must call `calibrate_clocks()` first. A literal cycle count
  passed to `sleep_cycles` is a different duration on every CPU.
- hrtimer-grade precision (≤ 1 µs jitter target on a quiet CPU).
- Timer wheel (`timer_list`, §3.2.2) for coarse kernel timeouts that are
  usually cancelled before they fire (`msleep`, park backstops).

### 3.2.1 hrtimers (`narf_time::hrtimer`, Linux `kernel/time/hrtimer.c`)

| Linux | NARF |
| --- | --- |
| `struct hrtimer_cpu_base` (per CPU) | `HrTimerCpuBase`, allocated per CPU at bring-up (`hrtimers_prepare_cpu`); a static array holds only pointers |
| `HRTIMER_MAX_CLOCK_BASES` = MONOTONIC, REALTIME, BOOTTIME, TAI + `_SOFT` | the same eight (`ClockId`). MONOTONIC is `monotonic_ns()`, the NTP-steered clock programs read; the other bases' offsets are the wall (+TAI) offset for REALTIME/TAI and `offs_boot` for BOOTTIME (time spent suspended; MONOTONIC excludes it, `timekeeping_suspend`/`timekeeping_resume` around s2idle). Expiry checks each base against its own clock, so a timer never fires before its clock reaches it as the NTP rate moves. Clockevents are programmed on raw counter time (`mono_to_raw_cycles`) |
| `ktime_expiry_to_cycles` | `ns_to_deadline_cycles` (`steer::cycles_at`): the first counter cycle at which MONOTONIC reads the expiry at its present rate. A later change of the rate does not re-program an event, as in Linux: the interrupt finds the timer not due and programs the rest, or is late by what the rate changed |
| `struct timerqueue_head` (rbtree, leftmost cached) | `timerqueue::TimerQueueHead`: intrusive red-black tree, earliest cached; FIFO on equal expiry |
| `struct hrtimer`, `hrtimer_setup` | `HrTimer::new(fn, clock, mode)` — caller-owned storage, intrusive node |
| `hrtimer_start_range_ns`, `_softexpires` / `expires` | `hrtimer_start_range_ns(timer, tim, delta, mode)`; expiry runs at `softexpires`, the clockevent is programmed for `expires` |
| `switch_hrtimer_base` | an unpinned (re)start moves the timer to the calling CPU's base, except while its callback runs |
| `hrtimer_try_to_cancel` / `hrtimer_cancel` | same (1 / 0 / -1; cancel waits out a running callback) |
| `hrtimer_forward`, `hrtimer_get_remaining`, `hrtimer_active` | `HrTimer::forward`, `hrtimer_get_remaining`, `HrTimer::is_active` |
| `hrtimer_interrupt` (hard expiry, re-program) | `hrtimer_interrupt()` from each CPU's own timer interrupt; returns the next event for the arch code to program |
| `hrtimer_interrupt`'s retries, `hang_detected`, `hrtimer_rearm` | the hard queues run at most three times per pass; if the next expiry is past even then, the pass counts a hang and the CPU's next event is `now + min(max_hang_time, 100 ms)`. Until it, no path expires hard timers on that CPU and no enqueue programs the clockevent earlier (`__hrtimer_reprogram`). `/proc/timer_list` prints `nr_events`, `nr_retries`, `nr_hangs` and `max_hang_time` |
| `HRTIMER_SOFTIRQ` (`_SOFT` bases) | `hrtimer_run_softirq()` from the executor loop (raised by the hard interrupt); it runs the hard queues too, but only when the CPU's next event is due |
| `struct tick_sched` in `/proc/timer_list` | `clockevent::tick_sched_stats(cpu)`: `nohz`, `last_tick`, `tick_stopped`, `idle_calls`, `idle_sleeps`, `idle_entrytime`, `idle_waketime`, `last_jiffies`, `next_timer`, `idle_expires`, kept by `set_idle_tick` and `restart_local_tick` |
| `hrtimer_run_queues` (low-res tick) | `hrtimer_run_queues()` from periodic-only clockevents (uncalibrated LAPIC InitialCount fallback); one run of the queues per tick, without retries |
| `tick_program_event` | the arch arm callback (`set_arm_callback`): LAPIC TSC-deadline or TMICT one-shot, aarch64 `CNTP_TVAL` |
| `tick_device_uses_broadcast` / `CLOCK_EVT_FEAT_C3STOP` | x86 `timer_pump::update_broadcast()`: HPET broadcast only without a one-shot LAPIC primary or without ARAT |
| `hrtimer_reprogram` / `retrigger_next_event` / `trigger_dyntick_cpu` | local earlier event: program at once; remote earlier event: publish under the remote base lock, then one reschedule IPI whose handler re-programs (`retrigger_next_event`) |
| `tick_handle_periodic_broadcast` (global clockevent) | `hrtimer_run_all_bases()` from HPET / shared clockevent ticks |
| `hrtimer_get_next_event` (nohz) | `next_event_cycles_local()` (lock-free, IRQ-safe) |
| `hrtimers_cpu_dying` | `hrtimers_cpu_dying(cpu)`: moves every queued timer to the calling CPU |
| `trace_hrtimer_start`, `trace_timer_cancel` | every enqueue makes `hrtimer_start`, that of a periodic timer after its callback too, and every timer that leaves the wheel makes `timer_cancel`, before `timer_expire_entry` too |
| `struct hrtimer_sleeper`, `hrtimer_wakeup`, `schedule_hrtimeout_range` | `SleepHandle` (`arm`, `start`, `refresh_waker`, drop = cancel); expiry wakes by reference |
| `clock_was_set` | `clock_was_set()` republishes the vvar page, re-evaluates every base and calls the hook of `set_clock_was_set_notifier` (`timerfd_clock_was_set`); called by every wall-clock step (`clock_settime`, `settimeofday`, `ADJ_SETOFFSET`, an NTP step) and by a resume, not by slews |
| `hrtimer_setup` on a timer in use | `HrTimer::set_clock(clock)`, for a timer that is not queued |
| `struct alarm`, `alarm_bases[]` (`kernel/time/alarmtimer.c`) | a timer set up with `HrtimerMode::ALARM`, which is an alarm exactly while it is queued: no second queue. `alarmtimer::take_soonest()` walks the bases for the first one of CLOCK_REALTIME and CLOCK_BOOTTIME, for `alarmtimer_suspend` (`power/` §3.3). It also takes what `alarmtimer::freezerset(clock, expires)` left for a sleeper that the freezer got first |
| `current->timer_slack_ns`, `PR_SET_TIMERSLACK`, `/proc/<pid>/timerslack_ns` | `UserTaskCtx::timer_slack_ns` (`userspace/`), the range of nanosleep and futex park timers; 0 for SCHED_FIFO/RR (`__setscheduler_params`) |
| `select_estimate_accuracy` (fs/select.c) | `userspace::timer_slack::select_estimate_accuracy`: poll/select/epoll timeouts park with 0.1 % of the time left (0.5 % niced), ≤ 100 ms, ≥ the task slack |
| `timer_list.c` `print_timer` / `print_active_timers` | `snapshot_base(cpu, index, &mut Vec<TimerSnapshot>)` (one lock hold into pre-reserved space), `cpu_base_stats`, `clock_base_offset`, `clock_base_addr`; sleepers carry `owner_task` and `site` (Linux's former `CONFIG_TIMER_STATS` `start_pid` / `start_site`) |

Users today: `SleepUntil` (every kernel `sleep*`), the user-task park timer
behind nanosleep/clock_nanosleep, poll/ppoll/select/pselect/epoll_wait,
futex and rt_sigtimedwait timeouts and the console byte-waker backstop, the
scheduler's hrtick, and in `userspace/`: POSIX timers (`posix_timer_fn`, one
hrtimer per timer on its clock's base), ITIMER_REAL (`it_real_fn`, one per
process) and timerfd (`timerfd_tmrproc`, one per fd). Those three callbacks run
in hard IRQ, take only IRQ-safe locks, raise their signal or readiness
through alloc-free paths, and never restart the timer: a periodic one restarts
when its signal is taken or its fd is read. ITIMER_VIRTUAL/PROF and timers and
sleeps on the CPU-time clocks stay on the tick, as in Linux
(`run_posix_cpu_timers`).

Every CPU's local clockevent installs itself as the programmer when it
starts (the x86 LAPIC in TSC-deadline or TMICT one-shot mode; the aarch64
generic timer). An executor
round (`poll_one_round`, the run loop) is the softirq context: it expires the
CPU's due soft timers and any hard timer whose interrupt was not taken (a CPU
that runs with interrupts masked — the kernel-test runner — gets no timer
interrupt). Code that waits for a timer while spinning with interrupts
masked must run such a round; Linux never sleeps with interrupts off.
`reprogram_after_enqueue` does not rely on that round to arm a newly
enqueued soft timer: even while its softirq is pending it still programs
the clockevent when the new expiry is earlier than the programmed event,
so a timer enqueued in a context without an executor round is never left
with no clockevent armed for it (#2657).

A sleeper whose waker is a scheduler task waker (`set_hardirq_waker_predicate`)
is queued on a hard base and woken from the timer interrupt with
`wake_by_ref`; any other waker uses the `_SOFT` base and is woken from the
executor.

### 3.2.2 Timer wheel and timer migration (`narf_time::timer`, `narf_time::timer_migration`)

| Linux | NARF |
| --- | --- |
| `struct timer_base` × `BASE_LOCAL` / `BASE_GLOBAL` / `BASE_DEF` per CPU | three `TimerBase`s per CPU, allocated on first use (`timers_prepare_cpu`); pinned → LOCAL, deferrable → DEF, else GLOBAL |
| non-cascading wheel, `LVL_DEPTH` (9 at HZ=1000) × 64 buckets, `calc_wheel_index`, `pending_map` | same geometry and index arithmetic; a timer fires no earlier than its expiry and at most one level granularity later, the level chosen by its true distance from the present: arming on a base whose clock lags an overdue bucket by more than 64 jiffies first re-files its pending timers against the present (overdue ones due at once), so a stalled softirq cannot push a near-term timer into a coarse bucket |
| `struct timer_list`, `timer_setup` | `TimerList::new(fn, flags)` — caller-owned, intrusive bucket links |
| `mod_timer` / `timer_reduce` / `add_timer_on` / `timer_delete` / `try_to_del_timer_sync` / `timer_delete_sync` / `timer_shutdown(_sync)` / `timer_pending` | `mod_timer` / `timer_reduce` / `add_timer_on` / `del_timer` / `try_to_del_timer_sync` / `del_timer_sync` / `timer_shutdown(_sync)` / `is_pending`; `mod_timer_checked` also tells "armed now" from "refused, shut down" for owners that hold a reference per pending timer (`sk_reset_timer`); an unpinned re-arm moves to the calling CPU unless the callback runs; `forward_timer_base` before indexing |
| `__run_timers`, `collect_expired_timers`, `__next_timer_interrupt` | same, from `run_timer_softirq` in the executor round (`TIMER_SOFTIRQ`, raised by `timer_tick` from the timer interrupt when a base is due or, as `run_local_timers` does for `BASE_DEF`, when `tmigr_requires_handle_remote`). Collected timers stay linked (on the base's expiry list) and pending until their callback is about to run, so a delete racing the expiry unlinks them like any queued timer |
| `base->running_timer`, callback may free its timer | the base records the running timer by address; `del_timer_sync` waits on it; the wheel never touches a timer after calling its callback, which gets a `TimerRef` (pointer), so it may free the timer |
| `timer_setup` in a driver's object, `container_of`, `timer_shutdown_sync` at its removal | `device_timer::DeviceTimer<T>`: calls a method of the object it belongs to with a reference to it, or not at all once the object is being dropped. It goes with the object, also when the callback drops the last reference: that drop does not wait for the callback. The timer is a shared allocation |
| `get_next_timer_interrupt` / `tick_nohz_next_event` | `next_timer_event_ns_local()`, folded into the CPU's next clockevent event (`hrtimer::next_event_cycles_local`, `hrtimer_interrupt`, `retrigger_next_event`); DEF timers count only while the CPU is active; one tick out while `TIMER_SOFTIRQ` is raised (`local_timer_softirq_pending`) |
| `local_softirq_pending()` (timer softirqs) | `narf_time::softirq_pending_local()` / `softirq_pending_on(cpu)`: `TIMER_SOFTIRQ` or `HRTIMER_SOFTIRQ` raised and not yet run, or a due remote expiry (`tmigr_requires_handle_remote`). Linux runs these at `irq_exit`; here the executor round does, so the scheduler asks this before letting a running task keep the CPU at a tick and before its idle commit halts (`tick_nohz_stop_tick` never stops the tick with one pending). A raised event is not the next event, so this is the only place it shows |
| `trigger_dyntick_cpu` | a new first non-deferrable timer on another CPU's base kicks it (`hrtimer::kick_cpu_next_event`) |
| `timers_dead_cpu` | `timers_dead_cpu(cpu)` from CPU offline |
| `schedule_timeout` / `msleep` | `TimeoutHandle` (`process_timeout` wakes by reference); `narf_time::msleep`, `sleep_jiffies`, `sleep_until_jiffies` |
| `round_jiffies`, `round_jiffies_relative`, `round_jiffies_up(_relative)`, `__round_jiffies(_relative)` | same names; whole-second rounding with Linux's 3-jiffy-per-CPU skew (`round_jiffies_common_at` is the pure core); `msecs_to_jiffies` |
| (no Linux file) | `snapshot_wheel(cpu, base, &mut Vec<WheelTimerSnapshot>)`: pending wheel timers with level, bucket expiry and, for timeouts, the arming task and site — `/proc/timer_list`'s NARF wheel section |
| `struct tmigr_group` hierarchy, `TMIGR_CHILDREN_PER_GROUP` = 8 | `timer_migration::Tmigr`: level 0 groups CPUs sharing a last-level cache, level 1 groups those by package / NUMA node, level 2 fans in by eight, level 3 is the root (four levels reach one root for up to 4096 CPUs); built at CPU online (`tmigr_cpu_online(cpu, llc, node)` from the scheduler's CPU startup) |
| `migr_state` (active mask, migrator), `tmigr_active_up` / `tmigr_inactive_up` | per group: active children and one migrator child; going idle hands the role to an active sibling, and a group with none left goes idle in its parent; waking takes the role in a group without one and continues up. One atomic word per group (active mask, migrator, 16-bit sequence) changed only by compare-and-exchange, as Linux: activation takes no lock and leaves its queued events marked `ignore` (dropped lazily under the group lock); an inactive walk keeps a child group's bit if that child went active again meanwhile |
| `struct tmigr_event`, `tmigr_update_events` | an idle CPU's next GLOBAL expiry is an event in its group; an idle group's first event (with its CPU) is an event in the parent. A walk carries the child's view into the parent while holding the child's lock |
| `tmigr_cpu_deactivate` return / `tmc->wakeup` | only the CPU whose walk leaves the root idle (the last active CPU, or an idle CPU whose new timer reaches an idle root) wakes for the root's first event; every other idle CPU's next event leaves its GLOBAL timers out |
| `tmigr_requires_handle_remote` / `tmigr_handle_remote` / `tmigr_handle_remote_cpu` / `timer_expire_remote` | lock-free check from the executor round; the walk up the groups this CPU is migrator of (or that have none) pops (dequeues only: `ignore` is set by activation alone, and `tmigr_handle_remote_cpu` reads it as "that CPU went active") each due event and runs that idle CPU's GLOBAL base here, then requeues its next expiry; an active migrator's next event includes those groups' first events |
| `tmigr_cpu_offline` | from CPU offline, before `timers_dead_cpu` |

A CPU outside the hierarchy counts as active and handles its own timers.

Users (`timer_list` in Linux, on the wheel here): the console byte-waker park
backstop; `msleep` / `sleep_ms` (`schedule_timeout`); TCP's per-connection
timer (retransmit, delayed ACK, zero-window probe, keepalive, TIME-WAIT and
orphan FIN-WAIT-2, transmit-wait probe, deferred accept — one `timer_list`
per connection armed for the earliest deadline, holding a TCB reference while
pending, `sk_reset_timer` discipline); IPv4 fragment queue expiry
(`ip_expire`, one per queue); neighbour resolution (`neigh->timer`, one
per resolving neighbour) and the neighbour GC; the net-device transmit
watchdog (`dev_watchdog`, one per NIC); and every delayed work
(`narf_scheduler::workqueue::DelayedWork`: the writeback flusher, the LED
engine). Callbacks run in executor context with no base
lock held; `del_timer_sync` must not be called from the timer's own callback.

### 3.3 Clocksource / Clockevent abstractions (for arch backends)

```rust
pub trait Clocksource {
    fn read(&self) -> u64;
    fn frequency_hz(&self) -> u64;
    fn is_monotonic(&self) -> bool;
    fn rating(&self) -> u32;   // higher = preferred
}

pub trait Clockevent {
    fn set_oneshot_ns(&self, ns: u64);
    fn min_delta_ns(&self) -> u64;
    fn max_delta_ns(&self) -> u64;
}
```

Boot-time selection: walk available clocksources, pick the highest
rating that's also monotonic. Record the decision for telemetry.

`ClockEvent::set_idle_tick(stop_tick, budget_deadline) -> bool` replaces the
current CPU's idle budget deadline and stops or restarts its periodic tick.
Unsupported devices return false and retain periodic operation. Implementations
preserve caller IRQ state and the CPU's own next hrtimer event. `register_local`
publishes a static backend once per CPU; steady transitions read it without a
registry lock. `clockevent::set_idle_tick` also enforces the boot nohz policy;
`restart_local_tick` restores preemption before runnable task dispatch.

`narf_time::clocksource` is Linux's clocksource list and selection as
userspace sees it: `current()` / `available()` name the timekeeper's one
counter (`tsc`, `arch_sys_counter`); `set_override(name)` /
`apply_boot_param(cmdline)` record `override_name` (`clocksource=`) and the
selection keeps the counter when the name is not registered, as Linux does;
`unbind(name)` is `NoDevice` for an unknown name and `Busy` for the current
one, which has no fallback. LINUX-GAP: no second clocksource is registered,
so there is no run-time switch.

### 3.4 SMP synchronisation

- At boot, per-CPU counters are read in a coordinated protocol to
  estimate skew. Per-CPU offsets are stored in `CpuLocal` and applied
  on every `now_monotonic()` call if skew exceeds a documented
  threshold.
- Steady-state drift is re-estimated periodically. **Default cadence
  is platform-dependent: 10 s on bare-metal, 100 ms when the CPUID
  hypervisor leaf indicates a virtualised environment.** Live-migration
  on VMs (common in CI) can produce multi-microsecond TSC jumps that
  the 10-second window misses; the 100 ms cadence catches these
  before they corrupt enough downstream measurements to be obvious.
  Drift exceeding threshold raises a `tracing/` event.
- Invariant: `now_monotonic()` called from CPU A at wall time T is
  never earlier than `now_monotonic()` called from CPU B at wall
  time T' < T (i.e. cross-CPU monotonicity holds within the drift
  tolerance).

### 3.5 Wall-clock discipline (Stage 4)

- **NTP client** — the in-kernel SNTP client (`narf_net::sntp`,
  issue #1764) performs one UDP exchange against an explicit server
  (RFC 5905 §14), validates the reply (§8 offset/delay, bogus check,
  kiss-o'-death), and feeds the sample to the kernel discipline loop
  (§3.6). The kernel therefore *does* source NTP directly for the
  bootstrap sync the desktop and TLS certificate validation need — the
  Stage-4 "optional userspace daemon producing a signed adjustment
  stream" remains the future direction (a daemon can take over via the
  same `adjtimex` surface), but no such daemon exists yet and the
  clock cannot wait for one. Server discovery (DHCP option 42),
  authentication (NTS), and a periodic poll daemon are follow-ups;
  the client names no default server.
- **PTP (IEEE 1588)** — driver-level hook under `drivers/net/` for
  timestamps; discipline handled by the same userspace path.
- Wall-clock slewing is rate-limited; leap-seconds handled via smear
  (no monotonic violation ever).
- **hctosys** — `hctosys::rtc_hctosys(dev, read: Result<i64, i32>) ->
  i32` ports Linux `rtc_hctosys` for rtc0: the driver behind rtc0
  (rtc-cmos, rtc-pl031) passes its clock reading once registered; a
  time at or after 1970 and below `TIME_SETTOD_SEC_MAX` sets the wall
  clock to that second plus 500 ms, and the result (`rtc_hctosys_ret`,
  `-ENODEV` before any call) is kept. `hctosys::hctosys_show(name)` is
  sysfs `hctosys`: `1` for `rtc0` after a successful set, else `0`. The
  x86_64 boot CMOS anchor is the persistent clock and does not count.

### 3.6 NTP discipline state (`adjtimex(2)` surface)

```rust
pub mod ntp {
    pub struct Timex { /* the mutable half of struct __kernel_timex */ }

    /// `timekeeping_validate_timex()` — EPERM/EINVAL for a request this
    /// caller may not make or that names impossible values.
    pub fn validate(txc: &Timex, cap_sys_time: bool) -> Result<(), i64>;
    /// `ntp_adjtimex()` — apply the request's modes, fill in every
    /// reported field, return the clock state (TIME_OK / TIME_ERROR).
    pub fn adjtimex(txc: &mut Timex, now_sec: i64, now_nsec: i64) -> i64;
    /// Current TAI offset, seconds (`ADJ_TAI`). A change moves CLOCK_TAI,
    /// which `hrtimer::tai_offset_secs()` reads without a lock, and its
    /// hrtimers (`clock_was_set`).
    pub fn tai_offset() -> i32;

    /// Apply one SNTP sample: step the wall clock over the 128 ms
    /// threshold, else feed the phase to the PLL (`ADJ_OFFSET` path with
    /// full FLL/PLL frequency learning). First accepted sample takes over
    /// discipline (sets `STA_PLL`, clears `STA_UNSYNC`).
    pub fn apply_sample(
        offset_ns: i64, delay_ns: i64, root_dispersion_ns: i64, stratum: u8, now_sec: i64,
    ) -> DisciplineOutcome;
    /// Per-second discipline step (`second_overflow()`'s phase half):
    /// bump `time_maxerror`, drain `time_offset` exponentially into the
    /// wall offset. Called once per second by the NTP second timer.
    pub fn tick_second();
    /// Start the whole-second hrtimer that runs `tick_second` (once per
    /// second that passed, at most 64 at a time). Idempotent; boot starts
    /// it from an initcall after clock calibration.
    pub fn start_second_timer();

    // ADJ_*, STA_*, TIME_* constants (include/uapi/linux/timex.h).
}
```

The kernel's NTP variables (`tick_usec`, `time_status`, `time_freq`,
`time_offset`, the error estimates, the TAI offset) live here, with Linux's
boot defaults — `STA_UNSYNC`, so a query answers `TIME_ERROR` until a time
daemon clears the bit. `userspace/`'s `adjtimex` / `clock_adjtime` handlers
own the user-struct copy, the `CAP_SYS_TIME` gate and the `ADJ_SETOFFSET`
step into the wall offset; everything else is state kept here.

The discipline loop steers CLOCK_MONOTONIC, as Linux's `ntp_tick_length()` →
`timekeeping_adjust()` does (`narf_time::steer`):

```rust
pub mod steer {
    pub struct Params { pub cycle_last: u64, pub base_ns: u64, pub base_frac: u64, pub mult: u32, pub shift: u32 }
    impl Params {
        pub fn ns_at(&self, cyc: u64) -> u64;            // base_ns + ((cyc - cycle_last) * mult + base_frac) >> shift
        pub fn anchor_at(&self, cyc: u64) -> (u64, u64); // exact (base_ns, base_frac) at cyc
    }
    pub fn params() -> Params;          // seqlock snapshot (the vDSO publishes it)
    pub fn monotonic_ns() -> u64;       // narf_time::monotonic_ns
    pub fn cycles_at(ns: u64) -> u64;   // first cycle where it reads >= ns (ktime_expiry_to_cycles)
    pub fn ns_after(cyc: u64) -> u64;   // its time at a cycle, rounded up (deadline_cycles_to_ns)
    pub fn ns_to_cycles(ns: u64) -> u64; // cycles that ns of it take, rounded up
    pub fn rate() -> i64;               // ns/s << 32 the steered clock runs fast (+) of the counter
    pub fn set_rate(rate: i64);         // re-anchor at now, clamp ±11% (clocksource maxadj)
    pub fn set_vsyscall_notifier(f: fn()); // update_vsyscall
}
```

The steered clock is the counter (`now_cycles`) scaled by a multiplier the
NTP state sets; the rate is the tick length minus one second:
`tick_usec · USER_HZ` µs − 1 s, plus `time_freq` (clamped to ±500 ppm,
`MAXFREQ_SCALED`), plus the share `second_overflow()` added for this
second — one `ntp_offset_chunk()` of `time_offset` and up to `MAX_TICKADJ`
(500 µs) of an `adjtime(3)` offset. `adjtimex` changing the tick, the
frequency or the phase applies the new rate at once (`ntp_update_frequency`),
`apply_sample` does when the PLL learned a frequency, and `tick_second()`
recomputes it once per second; a whole-second hrtimer
(`ntp::start_second_timer`) runs `tick_second()` once for every second that
passed (at most 64 per expiry), on every machine — Linux's
`second_overflow()` from `update_wall_time`. (It used to run from
`clockevent::on_tick`, which only the HPET clockevent calls.) Every re-anchor keeps
the clock continuous to the `2^-shift` ns — `base_frac` carries the part of
a nanosecond below `base_ns`, as Linux's shifted `tkr_mono.xtime_nsec` does,
so at rate 0 the steered clock stays equal to the counter clock however
often it is re-anchored — and runs the vsyscall notifier. `now_wall()`
(CLOCK_REALTIME) is the steered clock plus the wall offset, which only steps
(`ADJ_SETOFFSET`, `clock_settime`, an SNTP sample over the step threshold)
move. Before the first rate the steered clock is the counter clock, and a
change of the counter's scale (`set_clock_hz`) or `ntp::__test_reset`
returns it there.

A reader that meets an update waits for it to end. Two cannot: an NMI inside an
update on its own CPU, and the panicking CPU, which may have stopped the
writer. Both read a second copy that holds the timekeeper from before the
update (Linux `tk_fast_mono`). When the kernel panics while CLOCK_MONOTONIC
stands still for a suspend, the panicking CPU lets it run on from where it
stopped, so the waits of the panic path end; Linux waits there with `mdelay`,
which reads the counter itself.

The kernel has the two timelines that Linux has:

- `monotonic_ns()` is `ktime_get()`, CLOCK_MONOTONIC for programs and for the
  kernel. The hrtimer MONOTONIC base, jiffies and the timer wheel, and every
  deadline in ns run on it, so a sleep, a timer or a timeout of any syscall takes
  its time of the clock that the program reads. `Deadline::after_ns` and
  `sleep_until(Deadline)` convert to counter cycles at the present rate.
- `local_clock()` is `local_clock()` / `sched_clock()`: the counter at its
  calibrated rate, never steered. It is CLOCK_MONOTONIC_RAW, the clock of the
  kernel log and that of perf (`perf_clock`). `now_cycles()`, `cycles_to_ns` and
  `ns_to_cycles` have the same scale: CPU time, hardware delays and measurements.
  `user_counter_epoch()` is the value of the counter user space reads (`RDTSC`;
  `CNTVCT_EL0` on aarch64) where `now_cycles()` was 0, so that `local_clock()`
  is `cycles_to_ns(user counter - user_counter_epoch())`: what perf's user page
  publishes as `time_zero` / `time_cycles` (Linux `arch_perf_update_userpage`).
  On aarch64 the kernel reads `CNTPCT_EL0`, and the difference between the two
  is taken from a few reads of both. It is exact when the counter is slow enough
  to stand still across them, and otherwise good to the time they take; an
  offset smaller than that reads as none.

The two drift apart; a value of one is never compared with a value of the other.
Both may be read in any context. An NMI that interrupts a re-anchor on its own CPU
reads the timekeeper from before it (Linux `tk_fast_mono`).

Still missing, see the `narf_time::ntp` module docs: the leap state machine
on this path (that is §3.5's smear), and PPS.

## 4. Invariants & safety properties

- `now_monotonic()` is wait-free and lock-free.
- `Instant` is strictly monotonic per CPU and non-decreasing across
  CPUs to within declared skew.
- `sleep_until(d)` wakes the Future at time ≥ `d`; never earlier.
  Latency budget documented per stage.
- Timer callbacks run inside the caller's domain (arriving as a waker
  on a Future). Hrtimer expiry callbacks run in hard-IRQ context (hard
  bases) or executor context (`_SOFT`), never with a base lock held; they
  must not allocate, free, block or cancel their own timer. Sleeper expiry
  wakes by reference only, so no `Arc` is released in IRQ context: the
  `Waker` is dropped by the sleeper's owner, in task context.
- A queued timer is a link that every domain follows (arm, cancel and expiry
  walk the CPU's queue under its base lock), so the timer inside a sleep or a
  timeout is a shared (FRAME-keyed) allocation, never one from the keyed slab
  window of the domain whose task sleeps. An owner that embeds a timer in an
  object of its own allocates that object the same way.
- Each CPU's timer interrupt expires only its own base and its clockevent
  carries only its own next event: a CPU that is stuck (interrupts masked,
  or never returning to its executor) delays only timers queued on it. No
  global lock or counter is on the enqueue/expire path; nothing on it has a
  capacity limit (intrusive nodes).
- No lost re-arm: an enqueue that becomes a base's earliest event either
  programs the local clockevent before returning, or (remote base) is
  published under that base's lock before an unconditional reschedule IPI
  whose handler re-programs from the base. A CPU entering tickless idle
  reads its next event after disabling interrupts, so it either sees the
  new event or takes the IPI after halting.
- Lock order: one CPU-base lock at a time (migration releases the old base
  before taking the new, with the timer marked migrating in between); a
  sleeper's waker lock is taken with no base lock held.
- Timer wheel: a timer fires no earlier than its expiry jiffy and at most
  one level granularity later; a timer deleted before its callback starts
  never runs, including one already collected for the expiry in progress;
  after `del_timer_sync` returns the callback is not running and the wheel
  holds no reference to the timer. The wheel never touches a timer once its
  callback has started.
- Timer migration: every idle CPU's earliest GLOBAL timer is represented,
  through its group chain, in the queue of the lowest group that still has
  a migrator, or in the root's when no CPU is active — in which case the
  CPU whose walk left the root idle wakes for it. So a GLOBAL timer is
  late only if its migrator does not run its executor round (an active CPU
  with interrupts masked), as a pinned timer is if its own CPU does not.
  Locks: `tmc` → group locks bottom-up, at most a child and its parent at
  once; no timer base lock is held across them. A group's active mask and
  migrator change only by sequence-counted compare-and-exchange; an event
  update re-reads the child's state under the child's and parent's locks
  and leaves an active child's event ignored, so a stale walk can add a
  spurious remote expiry (which rechecks under the CPU's `tmc` lock) but
  never drop an idle CPU's event.
- Wall-clock jumps (NTP step) never leak into monotonic time.
- Frequency changes from `arch/` (CPU DVFS) are invisible through
  this interface — the clocksource frequency is either invariant
  (TSC-invariant on modern x86_64, Generic Timer on aarch64) or
  calibrated in a way that makes it invariant.

## 5. Architecture notes

### x86_64
- **Clocksource:** invariant TSC (`CPUID.80000007H:EDX[8]`) + `rdtscp`
  for ordering. Fallback: HPET, then PM timer.
- **Clockevent:** TSC-deadline (`CPUID.01H:ECX[24]`); fallback to
  LAPIC timer in one-shot (TMICT) mode, its rate calibrated once against the
  TSC on the boot CPU (Linux `calibrate_APIC_clock`). AMD Zen 2/3/4 use the
  one-shot mode.
- Every CPU's LAPIC one-shot (either mode) carries `min(periodic tick,
  budget deadline, its own next hrtimer event)`. HPET is not armed for the
  same events; it remains the broadcast (programmed for the earliest event
  of any base, expiring every base) when LAPIC selection fails, only the
  uncalibrated InitialCount mode is available, or the LAPIC timer stops in
  deep C-states (no ARAT).
- **Boot calibration:** TSC ↔ PM timer or HPET cross-check to get
  frequency; CPUID leaf `0x15` on supported silicon. AMD's P-state-0
  definition is an estimate the HPET measurement refines (§3.1); Linux
  likewise takes no AMD TSC rate from a P-state.
- **SMP sync:** TSC is architecturally synchronised across cores on
  invariant-TSC silicon; still verify at boot to catch BIOS bugs.

### aarch64
- **Clocksource:** Arm Generic Timer (`CNTPCT_EL0`), frequency from
  `CNTFRQ_EL0`.
- **Clockevent:** physical timer (`CNTP_TVAL_EL0` + `CNTP_CTL_EL0`),
  per-CPU IRQ. Periodic; each tick runs `hrtimer_interrupt` and re-arms for
  `min(period, next hrtimer event)`, and an earlier enqueue pulls it in.
  No tickless idle yet, so remote enqueues need no IPI.
- **SMP sync:** Generic Timer is architecturally coherent across
  PE's in the same domain; no cross-CPU offset needed in practice.

## 6. Dependencies

- **Consumes:** `arch/` (counter + timer primitives), `boot/` (initial
  RTC read, calibration data), `interrupts/` (timer IRQ), `memory/`
  (per-CPU state + timer-wheel storage), `capabilities/` (Arm cap
  for `timer_oneshot`), `rcu/` (QSBR on the current-clocksource
  pointer so readers on the hot path don't lock).
- **Provides to:** `scheduler/` (deadlines, preemption tick), `tracing/`
  (timestamps), `crypto/` (reseed cadence, nonce epoch), `ipc/`
  (doorbell timeouts), `verification/` (benchmark timing), every
  subsystem that needs "sleep for N µs."

## 7. Stage assignment

| Stage | Lands                                                           |
| ----- | --------------------------------------------------------------- |
| 1     | Monotonic clock from TSC / `CNTPCT_EL0`; `sleep` / `sleep_until` ; timer wheel. |
| 2     | hrtimers, SMP skew detection + correction, timer-wheel + hrtimer coexistence. |
| 3     | Per-task cap-gated timers, integration with `crypto/` reseed.    |
| 4     | NTP/PTP userspace hooks, leap-second smear, wall-clock signing for audit trail. |

## 8. Resolved decisions

### 8.1 Per-CPU timekeeper snapshot (resolved)

**Decision:** **per-CPU snapshot updated on each timer tick**,
not per-call wall-clock derivation. Snapshot fields are
{`tsc_at_tick`, `wall_at_tick`, `tsc_freq_hz`}. `wall_clock()`
reads the snapshot, computes elapsed TSC since last tick,
multiplies by frequency. Total cost: ~30 cycles + a single
`RDTSC`.

The per-call derivation alternative was rejected because the
`RDTSC` overhead is identical but the conversion path adds
~50 more cycles for floating-point or fixed-point scaling
that snapshot pre-computes once per tick.

The snapshot ages by at most one tick (~1 ms); applications
needing sub-millisecond wall-clock precision should poll
`monotonic_ns()` and convert offline against the
boot-time-anchored wall-clock base (exposed as
`wall_clock_anchor()`).

### 8.2 Non-invariant TSC fallback (resolved)

**Decision:** **refuse to boot** on x86_64 silicon without
invariant TSC. The kernel panics at the timer-init stage with
a clear message ("CPU lacks invariant TSC; minimum required
since Nehalem; replace hardware").

HPET fallback was rejected because:
- HPET is being deprecated by Intel.
- HPET reads cost ~500 cycles each — 10× the invariant-TSC
  path; entire scheduler hot path slows down.
- aarch64's Generic Timer is always invariant; the asymmetry
  would mean two scheduler hot paths.

Pre-Nehalem x86_64 silicon (>15 years old) is the only
hardware excluded; this is acceptable.

### 8.3 Per-domain time (resolved)

**Decision:** **shared global monotonic clock**. Per-domain
monotonic clocks would help deterministic replay but at the
cost of every cross-domain message carrying a clock
translation. The complexity isn't worth it for v1.0.

Replay-debugging future work: a `Cap<TimeReplay, _>` that
gives a per-task virtualised clock for record-replay sessions.
Out of scope for v1.0.

### 8.4 Read-time capability (resolved)

**Decision:** **`monotonic_ns()` and `wall_clock()` are
universally callable**, no cap required. Reading time leaks
nothing (timing channels exist regardless; access to the
clock just makes them measurable, not exploitable).

Capabilities apply to time *modification* — only
`Cap<Time, Set>` may call `set_wall_clock` (held by the time
daemon, NTP client, or boot-time clock setup).

### 8.5 Leap-second policy (resolved)

**Decision:** **leap smear over a 24-hour window**. When the
NTP source signals an upcoming leap, the kernel adjusts the
wall-clock-vs-monotonic offset gradually: 1 second is smeared
across the 24 hours bracketing midnight UTC. Monotonic time
is unaffected.

Step adjustments and "repeat the second" alternatives were
rejected because they break monotonicity assumptions in
applications. Smearing matches Google's published policy
(adopted across most cloud platforms) and keeps user-visible
clocks monotonic.

The smear is observable to applications: during the smear
window, wall-clock progresses at 1.0000115 ×
monotonic-rate. This is documented; applications that need
strict UTC during a leap window read the leap-status flag
and explicit-step internally if desired.

## 9. ABI versioning

`time/` exports through SDK at `@v0`:

- `monotonic_ns()`, `monotonic_us()`, `monotonic_ms()`.
- `wall_clock()` returning `WallClock { sec, nsec }`.
- `Instant` / `Duration` types (Rust `core::time` re-exports
  + `Instant` newtype around monotonic_ns).
- Sleep primitives: `sleep_ns(ns).await`,
  `sleep_until(deadline).await`.

`TIME_ABI_MAJOR = 1`, `TIME_ABI_MINOR = 0`. New clock domains
(per-process clocks for cgroup-style accounting) would be
minor bumps.

## 10. Open questions

(none — all v0.1 questions resolved in §8)
