// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The NTP-steered timekeeper — Linux's `tk->tkr_mono` next to `tkr_raw`.
//!
//! [`monotonic_ns`] is Linux's `ktime_get`: CLOCK_MONOTONIC, for programs and
//! for the kernel alike, and CLOCK_BOOTTIME, CLOCK_REALTIME and CLOCK_TAI are
//! it plus an offset. It is the counter ([`crate::now_cycles`]) scaled by a
//! multiplier the NTP discipline adjusts, as `timekeeping_adjust` adjusts
//! `tk->tkr_mono.mult` to `ntp_tick_length()`. Every hrtimer, every jiffy and
//! every timeout given in ns runs on it, so a sleep of a second is a second of
//! the corrected clock. [`crate::local_clock`] (Linux `local_clock`, and
//! CLOCK_MONOTONIC_RAW) keeps the counter's own scale. [`crate::Instant`] and
//! [`crate::Deadline`] are counter values; [`cycles_at`] and [`ns_at`] convert
//! between them and this clock (Linux `ktime_expiry_to_cycles`).
//!
//! ```text
//! steered_ns(cyc) = base_ns + ((cyc - cycle_last) * mult + base_frac) >> shift
//! ```
//!
//! `shift` is the counter's (`wall::cyc_to_ns_mult_shift`). Whenever the
//! rate changes ([`set_rate`]: once per second from the NTP tick, and at
//! once from `adjtimex`, as `ntp_update_frequency` applies a change "without
//! waiting for the next second_overflow"), the timekeeper is re-anchored at
//! the current counter value — `base_ns` and `base_frac` take the time there
//! under the old multiplier — so the clock is continuous and only its slope
//! changes. `base_frac` is the part of a nanosecond below `base_ns`, in
//! `2^-shift` ns: like Linux's shifted `tkr_mono.xtime_nsec`, it carries the
//! fraction every anchor would otherwise round away. Without it each
//! re-anchor dropped up to 1 ns, so the steered clock fell behind the
//! counter by about half a nanosecond per re-anchor even at rate 0, and its
//! offset from the counter clock moved by a nanosecond from one read to the
//! next.
//! Readers take a seqlock snapshot and read the counter inside it, which
//! keeps the clock monotonic across a re-anchor. An NMI that lands in the
//! middle of one reads the timekeeper from before it, of which there is a
//! second copy (Linux `tk_fast_mono`): it would wait for its own CPU. The
//! panicking CPU reads that copy too, since the CPU it stopped may have been
//! the writer.
//!
//! Until a rate is first set (`mult == 0`) the steered clock IS the counter
//! clock.
//!
//! The vDSO publishes the same four numbers (`update_vsyscall`); every
//! re-anchor runs the vsyscall notifier so it never computes with a stale
//! slope.

use core::sync::atomic::{fence, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// ns per second.
const NSEC_PER_SEC: i64 = 1_000_000_000;

/// Linux `clocksource_max_adjustment`: the multiplier is never moved more
/// than 11% from the counter's.
const MAX_ADJ_PERCENT: i64 = 11;

/// The largest rate [`set_rate`] applies, ns/s << 32.
const MAX_RATE: i64 = (MAX_ADJ_PERCENT * NSEC_PER_SEC / 100) << 32;

/// The numbers of one timekeeper (`struct tk_read_base`). Writers hold
/// [`WRITER`].
struct Anchor {
    /// Monotonic counter cycles ([`crate::now_cycles`]) at the anchor.
    cycle_last: AtomicU64,
    /// Steered ns at `cycle_last`, whole nanoseconds.
    base_ns: AtomicU64,
    /// The sub-nanosecond rest of the steered time at `cycle_last`, in
    /// `2^-shift` ns (`< 1 << shift`).
    base_frac: AtomicU64,
    /// Steered multiplier, with the counter's shift. 0: never steered — the
    /// steered clock reads the counter clock.
    mult: AtomicU32,
}

impl Anchor {
    const fn new() -> Self {
        Self {
            cycle_last: AtomicU64::new(0),
            base_ns: AtomicU64::new(0),
            base_frac: AtomicU64::new(0),
            mult: AtomicU32::new(0),
        }
    }

    fn load(&self) -> Params {
        let mult = self.mult.load(Ordering::Relaxed);
        let params = Params {
            cycle_last: self.cycle_last.load(Ordering::Relaxed),
            base_ns: self.base_ns.load(Ordering::Relaxed),
            base_frac: self.base_frac.load(Ordering::Relaxed),
            mult,
            shift: crate::wall::cyc_to_ns_mult_shift().1,
        };
        if mult == 0 {
            unsteered()
        } else {
            params
        }
    }

    fn store(&self, p: &Params) {
        self.cycle_last.store(p.cycle_last, Ordering::Relaxed);
        self.base_ns.store(p.base_ns, Ordering::Relaxed);
        self.base_frac.store(p.base_frac, Ordering::Relaxed);
        self.mult.store(p.mult, Ordering::Relaxed);
    }
}

/// The timekeeper, whole while [`SEQ`] is even.
static ANCHOR: Anchor = Anchor::new();
static SEQ: AtomicU32 = AtomicU32::new(0);
/// What [`ANCHOR`] was while [`SEQ`] is odd, for an NMI on [`WRITER_CPU`] and
/// for the panicking CPU.
static ANCHOR_BEFORE: Anchor = Anchor::new();
/// The CPU inside [`write`], or [`NO_CPU`].
static WRITER_CPU: AtomicUsize = AtomicUsize::new(NO_CPU);
const NO_CPU: usize = usize::MAX;
/// The rate the multiplier was derived from, ns/s << 32.
static RATE: AtomicI64 = AtomicI64::new(0);
/// Serialises writers; readers never take it.
static WRITER: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
/// `update_vsyscall`: run after every re-anchor.
static VSYSCALL_NOTIFIER: AtomicUsize = AtomicUsize::new(0);

/// One consistent timekeeper snapshot (the vDSO's `vdso_clock` fields).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Params {
    pub cycle_last: u64,
    pub base_ns: u64,
    /// Sub-nanosecond rest of the time at the anchor, `2^-shift` ns.
    pub base_frac: u64,
    pub mult: u32,
    pub shift: u32,
}

impl Params {
    /// The steered time at counter value `cyc` in `2^-shift` ns past
    /// `base_ns` (`delta * mult + xtime_nsec`, Linux
    /// `timekeeping_cycles_to_ns` before the shift).
    #[inline]
    fn shifted_since_base(&self, cyc: u64) -> u128 {
        let delta = cyc.saturating_sub(self.cycle_last);
        delta as u128 * self.mult as u128 + self.base_frac as u128
    }

    /// Steered ns at counter value `cyc`. A `cyc` before the anchor reads
    /// as the anchor (Linux `clocksource_delta` treats a negative delta as
    /// 0), so a reader racing a re-anchor never goes backwards.
    #[inline]
    pub fn ns_at(&self, cyc: u64) -> u64 {
        self.base_ns
            .wrapping_add((self.shifted_since_base(cyc) >> self.shift) as u64)
    }

    /// The time at counter value `cyc`, rounded up to a whole ns: once the
    /// clock reads that, the counter is at `cyc` or past it.
    #[inline]
    fn ns_after(&self, cyc: u64) -> u64 {
        let round_up = (1u128 << self.shift) - 1;
        let ns = (self.shifted_since_base(cyc) + round_up) >> self.shift;
        self.base_ns
            .saturating_add(u64::try_from(ns).unwrap_or(u64::MAX))
    }

    /// The first counter value at which the clock reads `ns` or more, or the
    /// anchor for an `ns` before it (`ktime_expiry_to_cycles`).
    #[inline]
    fn cycles_at(&self, ns: u64) -> u64 {
        let Some(delta) = ns.checked_sub(self.base_ns) else {
            return self.cycle_last;
        };
        // `((delta << shift) - base_frac) / mult`, rounded up, in 64 bits:
        // what is left of `delta` after whole multiples of `mult` is below
        // 2^32, and so is `base_frac`, as `shift` is at most 32.
        let mult = u64::from(self.mult);
        let (whole, rest) = (delta / mult, delta % mult);
        if whole.leading_zeros() < self.shift {
            return u64::MAX;
        }
        let rest = rest << self.shift;
        let cycles = match rest.checked_sub(self.base_frac) {
            Some(rest) => (whole << self.shift).saturating_add(rest.div_ceil(mult)),
            None => (whole << self.shift).saturating_sub((self.base_frac - rest) / mult),
        };
        self.cycle_last.saturating_add(cycles)
    }

    /// The exact anchor at counter value `cyc`: (`base_ns`, `base_frac`).
    /// A timekeeper re-anchored there reads the same time this one does at
    /// every later `cyc`, to the `2^-shift` ns, while its slope is the same.
    #[inline]
    pub fn anchor_at(&self, cyc: u64) -> (u64, u64) {
        let shifted = self.shifted_since_base(cyc);
        let frac_mask = (1u128 << self.shift) - 1;
        (
            self.base_ns.wrapping_add((shifted >> self.shift) as u64),
            (shifted & frac_mask) as u64,
        )
    }
}

/// The counter clock as `Params`: what the steered clock is before any rate.
fn unsteered() -> Params {
    let (mult, shift) = crate::wall::cyc_to_ns_mult_shift();
    Params {
        cycle_last: 0,
        base_ns: 0,
        base_frac: 0,
        mult,
        shift,
    }
}

/// The copy of the timekeeper that is whole at sequence number `seq`, or `None`
/// for a reader that waits for the writer. An NMI inside [`write`] on this CPU
/// cannot wait, and neither can the panicking CPU: it may have stopped the
/// writer there.
#[inline]
fn whole_copy(seq: u32) -> Option<&'static Anchor> {
    if seq & 1 == 0 {
        return Some(&ANCHOR);
    }
    let cannot_wait = WRITER_CPU.load(Ordering::Relaxed) == narf_lib::percpu::current_cpu()
        || narf_lib::panic_cpu::on_this_cpu();
    cannot_wait.then_some(&ANCHOR_BEFORE)
}

/// Read the timekeeper and, inside the same seqlock section, `f` (Linux reads
/// the clocksource inside `read_seqcount_begin/retry`). Any context.
#[inline]
fn read<T>(f: impl Fn() -> T) -> (Params, T) {
    loop {
        let seq = SEQ.load(Ordering::Acquire);
        let Some(copy) = whole_copy(seq) else {
            core::hint::spin_loop();
            continue;
        };
        let params = copy.load();
        let value = f();
        fence(Ordering::Acquire);
        if SEQ.load(Ordering::Relaxed) == seq {
            return (params, value);
        }
    }
}

/// Replace the timekeeper with what `f` makes of the present one and the
/// counter (`timekeeping_update`). IRQ-safe.
fn write(rate: i64, f: impl FnOnce(&Params, u64) -> Params) {
    let _w = WRITER.lock();
    WRITER_CPU.store(narf_lib::percpu::current_cpu(), Ordering::Relaxed);
    let seq = SEQ.load(Ordering::Relaxed);
    SEQ.store(seq.wrapping_add(1), Ordering::Release);
    fence(Ordering::Release);
    // Read the counter only now: a reader that finished before the odd
    // store above read it earlier, so the new anchor is not before it.
    let new = f(&ANCHOR.load(), crate::now_cycles());
    ANCHOR.store(&new);
    RATE.store(rate, Ordering::Relaxed);
    SEQ.store(seq.wrapping_add(2), Ordering::Release);
    fence(Ordering::Release);
    ANCHOR_BEFORE.store(&new);
    WRITER_CPU.store(NO_CPU, Ordering::Release);
}

/// The timekeeper and the counter, read together.
#[inline]
pub(crate) fn snapshot_with_now() -> (Params, u64) {
    read(crate::now_cycles)
}

/// The current timekeeper snapshot, for the vDSO.
pub fn params() -> Params {
    read(|| ()).0
}

/// CLOCK_MONOTONIC, ns (`ktime_get`). Any context.
#[inline]
pub fn monotonic_ns() -> u64 {
    let (p, now) = snapshot_with_now();
    p.ns_at(now)
}

/// `ktime_expiry_to_cycles`: the first counter value
/// ([`crate::now_cycles`]) at which CLOCK_MONOTONIC reads `ns` or more at the
/// present rate. An `ns` that has passed gives a counter value that has.
#[inline]
pub fn cycles_at(ns: u64) -> u64 {
    params().cycles_at(ns)
}

/// The CLOCK_MONOTONIC time, at the present rate, by which the counter has
/// certainly reached `cyc`.
#[inline]
pub fn ns_after(cyc: u64) -> u64 {
    params().ns_after(cyc)
}

/// How many counter cycles `ns` of CLOCK_MONOTONIC take at the present rate,
/// rounded up.
#[inline]
pub fn ns_to_cycles(ns: u64) -> u64 {
    Params {
        cycle_last: 0,
        base_ns: 0,
        base_frac: 0,
        ..params()
    }
    .cycles_at(ns)
}

/// The rate the steered clock runs at against the counter, ns/s << 32.
pub fn rate() -> i64 {
    RATE.load(Ordering::Relaxed)
}

/// Install the `update_vsyscall` hook (the vDSO republishes its clock data).
pub fn set_vsyscall_notifier(f: fn()) {
    VSYSCALL_NOTIFIER.store(f as usize, Ordering::Release);
}

/// `update_vsyscall`, for the offsets between the clocks too: a step of one
/// ([`crate::hrtimer::clock_was_set`]) runs it as every re-anchor does.
pub(crate) fn notify_vsyscall() {
    let raw = VSYSCALL_NOTIFIER.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: only `fn()` values are stored by the setter.
        let f: fn() = unsafe { core::mem::transmute(raw) };
        f();
    }
}

/// The multiplier for `rate` (ns/s << 32) on top of the counter's `raw`:
/// `raw · (1 + rate / 1e9 / 2^32)`, without a 128-bit division.
fn mult_for(raw: u32, rate: i64) -> u32 {
    // The rate as a 2^-32 fraction of one: |rate| ≤ MAX_RATE ≈ 4.7e17, so
    // the quotient fits and the i128 product cannot overflow.
    let frac = rate / NSEC_PER_SEC;
    let adj = ((raw as i128 * frac as i128) >> 32) as i64;
    (raw as i64 + adj).clamp(1, u32::MAX as i64) as u32
}

/// Re-anchor the timekeeper at now and run it at `rate` (ns/s << 32) from
/// here on, clamped to ±11% (`clocksource_max_adjustment`). IRQ-safe.
pub fn set_rate(rate: i64) {
    let rate = rate.clamp(-MAX_RATE, MAX_RATE);
    write(rate, |old, now| {
        let (base_ns, base_frac) = old.anchor_at(now);
        let (raw, shift) = crate::wall::cyc_to_ns_mult_shift();
        Params {
            cycle_last: now,
            base_ns,
            base_frac,
            mult: mult_for(raw, rate),
            shift,
        }
    });
    notify_vsyscall();
}

/// The counter's scale changed (`wall::set_clock_hz`): the steered clock
/// falls back to the counter clock until the next [`set_rate`]. Only boot
/// calibration and tests change the scale.
pub(crate) fn reset_to_counter() {
    write(0, |_, _| Params {
        mult: 0,
        ..unsteered()
    });
    notify_vsyscall();
}

#[cfg(test)]
mod host_tests {
    use super::*;

    #[test]
    fn mult_for_scales_by_the_rate() {
        let raw = 915_000_000u32;
        assert_eq!(mult_for(raw, 0), raw);
        // +500 ppm: raw * 1.0005, within a unit.
        let m = mult_for(raw, 500_000i64 << 32);
        assert!((m as i64 - 915_457_500).abs() <= 1);
        let m = mult_for(raw, -(500_000i64 << 32));
        assert!((m as i64 - 914_542_500).abs() <= 1);
    }

    #[test]
    fn params_ns_at_is_continuous_at_the_anchor() {
        let p = Params {
            cycle_last: 1_000,
            base_ns: 5_000,
            base_frac: 0,
            mult: 1 << 31,
            shift: 32,
        };
        assert_eq!(p.ns_at(1_000), 5_000);
        assert_eq!(p.ns_at(999), 5_000);
        assert_eq!(p.ns_at(3_000), 6_000);
    }
}

// Like the crate's other kernel tests (`mod tests` in lib.rs), compiled in
// every build; narf-time has no `kernel-test` feature.
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A counter scale that does not divide evenly: every conversion leaves
    /// a fraction of a nanosecond.
    const RAW: u32 = 2_796_202_667; // ~0.651 ns per cycle at shift 32
    const SHIFT: u32 = 32;

    fn counter_ns(cyc: u64) -> u64 {
        ((cyc as u128 * RAW as u128) >> SHIFT) as u64
    }

    fn reanchor(p: &Params, cyc: u64, mult: u32) -> Params {
        let (base_ns, base_frac) = p.anchor_at(cyc);
        Params {
            cycle_last: cyc,
            base_ns,
            base_frac,
            mult,
            shift: p.shift,
        }
    }

    /// At rate 0 the steered clock is the counter clock to the nanosecond
    /// however often it is re-anchored (`tick_second` does once a second),
    /// as Linux's `xtime_nsec` keeps the shifted remainder. Rounding each
    /// anchor to whole nanoseconds lost up to 1 ns per re-anchor.
    fn smoke_steer_reanchoring_at_rate_zero_keeps_the_counter_clock() -> TestResult {
        let mut p = Params {
            cycle_last: 0,
            base_ns: 0,
            base_frac: 0,
            mult: RAW,
            shift: SHIFT,
        };
        let mut cyc = 0u64;
        for step in 0..10_000u64 {
            cyc += 1_536_000_000 + step * 7_919;
            p = reanchor(&p, cyc, RAW);
            for probe in [cyc, cyc + 1, cyc + 3, cyc + 1_000_003] {
                if p.ns_at(probe) != counter_ns(probe) {
                    return TestResult::Fail(
                        "re-anchoring at rate 0 drifted off the counter clock",
                    );
                }
            }
            if p.base_frac >= 1 << SHIFT {
                return TestResult::Fail("base_frac holds a whole nanosecond");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "time/steer",
        smoke_steer_reanchoring_at_rate_zero_keeps_the_counter_clock
    );

    /// Which copy a reader takes while another CPU is inside [`write`]: none,
    /// except on the panicking CPU, which would wait for a stopped writer.
    fn smoke_steer_panic_reads_past_a_stopped_writer() -> TestResult {
        narf_lib::sync::without_interrupts(|| {
            // With the lock held nobody writes, so `WRITER_CPU` is not us.
            let _no_writer = WRITER.lock();
            let me = narf_lib::percpu::current_cpu();
            let (even, odd) = (2, 3);
            let waits = whole_copy(odd).is_none();
            narf_lib::panic_cpu::__test_set_panic_cpu(Some(me));
            let before = whole_copy(odd).is_some_and(|c| core::ptr::eq(c, &ANCHOR_BEFORE));
            let present = whole_copy(even).is_some_and(|c| core::ptr::eq(c, &ANCHOR));
            narf_lib::panic_cpu::__test_set_panic_cpu(None);
            if !waits {
                return TestResult::Fail("a reader took a copy in the middle of an update");
            }
            if !before || !present {
                return TestResult::Fail("the panicking CPU waits for the writer it stopped");
            }
            TestResult::Pass
        })
    }
    kernel_test_in!("time/steer", smoke_steer_panic_reads_past_a_stopped_writer);

    /// A rate change re-anchors without a step: at the anchor and one cycle
    /// before it the new timekeeper reads what the old one did.
    fn smoke_steer_reanchoring_with_a_new_rate_is_continuous() -> TestResult {
        let old = Params {
            cycle_last: 123_456_789,
            base_ns: 987_654_321,
            base_frac: (1 << SHIFT) - 5,
            mult: RAW,
            shift: SHIFT,
        };
        let at = 9_876_543_210u64;
        let new = reanchor(&old, at, mult_for(RAW, 500_000i64 << 32));
        if new.ns_at(at) != old.ns_at(at) || new.ns_at(at - 1) != old.ns_at(at) {
            return TestResult::Fail("a re-anchor at a new rate stepped the clock");
        }
        if new.ns_at(at + 1_000_000) <= old.ns_at(at + 1_000_000) {
            return TestResult::Fail("a +500 ppm re-anchor did not run faster");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "time/steer",
        smoke_steer_reanchoring_with_a_new_rate_is_continuous
    );

    /// CLOCK_MONOTONIC minus the counter clock, at one counter value.
    fn offset_ns() -> i64 {
        let (p, now) = snapshot_with_now();
        p.ns_at(now) as i64 - crate::cycles_to_ns(now) as i64
    }

    /// The live timekeeper: from the boot state, re-anchoring at rate 0 (the
    /// NTP tick does it every second with no NTP source) leaves CLOCK_MONOTONIC
    /// equal to the counter clock, so `offset_ns` stays exactly 0 read after
    /// read. Before `base_frac` it flipped between 0 and -1 ns and crept
    /// down.
    fn smoke_steer_rate_zero_reanchors_leave_no_offset() -> TestResult {
        crate::ntp::__test_reset();
        let mut result = TestResult::Pass;
        for _ in 0..1_000 {
            set_rate(0);
            for _ in 0..4 {
                if offset_ns() != 0 {
                    result = TestResult::Fail(
                        "re-anchoring at rate 0 moved CLOCK_MONOTONIC off the counter clock",
                    );
                }
            }
        }
        crate::ntp::__test_reset();
        result
    }
    kernel_test_in!(
        "time/steer",
        smoke_steer_rate_zero_reanchors_leave_no_offset
    );

    /// `(cycle_last, base_ns, base_frac)` and rates of the conversion tests.
    fn timekeepers() -> impl Iterator<Item = Params> {
        const RATES: [i64; 6] = [0, 1, 500_000, -500_000, 110_000_000, -110_000_000];
        // 1.536 GHz, 4.0 GHz, 62.5 MHz (an aarch64 generic timer) and the
        // scale before calibration.
        const SCALES: [(u32, u32); 4] = [(RAW, SHIFT), (1 << 30, 32), (1 << 31, 27), (1, 0)];
        SCALES.into_iter().flat_map(|(raw, shift)| {
            RATES.into_iter().map(move |rate| Params {
                cycle_last: 123_456_789,
                base_ns: 987_654_321,
                base_frac: (1 << shift) - 1,
                mult: mult_for(raw, rate << 32),
                shift,
            })
        })
    }

    /// A deadline is the first counter value at which the clock reads its
    /// time, whatever the rate (`ktime_expiry_to_cycles`), and the counter is
    /// there when the clock reads the time of a counter value.
    fn smoke_steer_deadline_conversions_are_exact() -> TestResult {
        const AHEAD: [u64; 9] = [
            0,
            1,
            2,
            999,
            1_000_000,
            1_000_000_007,
            3_600_000_000_011,
            31_557_600_000_000_000,
            1 << 60,
        ];
        for p in timekeepers() {
            for ahead in AHEAD {
                let ns = p.base_ns + ahead;
                let cyc = p.cycles_at(ns);
                if p.ns_at(cyc) < ns {
                    return TestResult::Fail("the clock has not reached a deadline at its cycle");
                }
                if cyc > p.cycle_last && p.ns_at(cyc - 1) >= ns {
                    return TestResult::Fail("a deadline is later than the clock reaches it");
                }
                let cyc = p.cycle_last + ahead;
                let ns = p.ns_after(cyc);
                if ns == u64::MAX {
                    continue; // Centuries of a slow counter: never.
                }
                if p.cycles_at(ns) < cyc {
                    return TestResult::Fail("the counter is not yet at a cycle at its time");
                }
                if ns > p.ns_at(cyc) + 1 {
                    return TestResult::Fail("the time of a cycle is later than need be");
                }
            }
            if p.cycles_at(0) != p.cycle_last || p.cycles_at(p.base_ns - 1) != p.cycle_last {
                return TestResult::Fail("a time before the anchor is not in the past");
            }
            if p.cycles_at(u64::MAX) < p.cycles_at(u64::MAX / 2) {
                return TestResult::Fail("the end of time wrapped");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("time/steer", smoke_steer_deadline_conversions_are_exact);

    /// An NMI that interrupts a re-anchor on its own CPU reads the clock from
    /// before it and returns, where it would spin for ever on the seqlock.
    fn smoke_steer_read_inside_a_write_returns() -> TestResult {
        crate::ntp::__test_reset();
        set_rate(250_000 << 32);
        let (before, was) = (params(), monotonic_ns());
        let mut inside = (before, 0);
        write(0, |old, _| {
            inside = (params(), monotonic_ns());
            *old
        });
        crate::ntp::__test_reset();
        if inside.0 != before {
            return TestResult::Fail("a read inside a re-anchor saw half of it");
        }
        if !(was..=was + 1_000_000_000).contains(&inside.1) {
            return TestResult::Fail("a read inside a re-anchor is off the clock");
        }
        TestResult::Pass
    }
    kernel_test_in!("time/steer", smoke_steer_read_inside_a_write_returns);

    /// The clocks of the kernel, 10% slow: CLOCK_MONOTONIC and the jiffies
    /// lose 10 ms in 100 ms of the counter, and `local_clock` none. A
    /// `Deadline` and a timer expiry given in ns are ns of CLOCK_MONOTONIC.
    ///
    /// The NTP second timer ([`crate::ntp::tick_second`]) sets the rate from
    /// the NTP state once a second, on whichever CPU it is queued. A try that
    /// it landed in measured two rates and says nothing: the next one is over
    /// long before the timer is due again.
    fn smoke_steer_kernel_time_follows_the_rate() -> TestResult {
        for _ in 0..5 {
            crate::ntp::__test_reset();
            let verdict = kernel_time_at_a_tenth_slower();
            crate::ntp::__test_reset();
            if let Some(result) = verdict {
                return result;
            }
        }
        TestResult::Fail("no 100 ms without a re-anchor or a stalled CPU")
    }

    /// One try of [`smoke_steer_kernel_time_follows_the_rate`]: `None` if the
    /// timekeeper was re-anchored behind its back, or the CPU stood still
    /// between two clocks.
    fn kernel_time_at_a_tenth_slower() -> Option<TestResult> {
        const MS: u64 = 1_000_000;
        const SLOWER: i64 = -(100_000_000 << 32);
        set_rate(SLOWER);
        let ours = params();
        if rate() != SLOWER {
            return None;
        }
        let sample = || {
            narf_lib::sync::without_interrupts(|| {
                let raw = crate::local_clock();
                let clocks = (raw, monotonic_ns(), crate::timer::jiffies());
                // A CPU that lost its host in between read them at different
                // times.
                (crate::local_clock() - raw < MS / 10).then_some(clocks)
            })
        };
        let start = sample()?;
        while crate::local_clock() < start.0 + 100 * MS {
            core::hint::spin_loop();
        }
        let end = sample()?;
        // Where 90 ms from now is on the counter, with the counter read on
        // either side of that now: a CPU that loses its host in between
        // widens the range the answer may be in, and does not move it.
        let around = |event: &dyn Fn() -> u64| {
            let before = crate::now_cycles();
            let event = event();
            (before, event, crate::now_cycles())
        };
        let deadline = around(&|| crate::Deadline::after_ns(90 * MS).as_instant().as_cycles());
        let expiry = around(&|| crate::hrtimer::ns_to_deadline_cycles(monotonic_ns() + 90 * MS));
        if params() != ours {
            return None;
        }
        // 100 ms of the counter, give or take the rounding of a cycle and a
        // nanosecond.
        let is_100_ms = |(before, event, after): (u64, u64, u64)| {
            crate::cycles_to_ns(event.saturating_sub(before)) >= 100 * MS - 1_000
                && crate::cycles_to_ns(event.saturating_sub(after)) <= 100 * MS + 1_000
        };

        let raw = end.0 - start.0;
        let lost = raw.saturating_sub(end.1 - start.1);
        // A timer interrupt between two reads, or a slow virtual counter.
        if lost.abs_diff(raw / 10) > 2 * MS {
            return Some(TestResult::Fail(
                "CLOCK_MONOTONIC does not run at the steered rate",
            ));
        }
        if (end.2 - start.2).abs_diff((end.1 - start.1) / MS) > 1 {
            return Some(TestResult::Fail("jiffies do not count CLOCK_MONOTONIC"));
        }
        if !is_100_ms(deadline) {
            return Some(TestResult::Fail(
                "a Deadline is not in CLOCK_MONOTONIC time",
            ));
        }
        if !is_100_ms(expiry) {
            return Some(TestResult::Fail(
                "an hrtimer's event is not in CLOCK_MONOTONIC time",
            ));
        }
        Some(TestResult::Pass)
    }
    kernel_test_in!("time/steer", smoke_steer_kernel_time_follows_the_rate);
}
