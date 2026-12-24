// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `activity` level maths, shared by the module and the smokes.

/// The LED engine's period (`narf_drivers_leds::triggers::TICK_MS`).
pub const TICK_MS: u32 = 100;

/// Busy percentage (`0..=100`) over a sample: `idle_ns` is the idle
/// time the online CPUs accumulated in `wall_ns`, `cpus` how many were
/// online. Linux computes the same figure from the busy columns of
/// `kcpustat`; NARF accounts idle, so busy is the rest.
#[must_use]
pub fn usage_percent(idle_ns: u64, wall_ns: u64, cpus: u32) -> u32 {
    let total = wall_ns.saturating_mul(u64::from(cpus.max(1)));
    if total == 0 {
        return 0;
    }
    let busy = total - idle_ns.min(total);
    (busy.saturating_mul(100) / total) as u32
}

/// Linux's target load: one CPU's worth (`100 / cpus`), or 50 % on a
/// single CPU.
#[must_use]
pub fn target_load(cpus: u32) -> u32 {
    if cpus > 1 {
        (100 / cpus).max(1)
    } else {
        50
    }
}

/// Linux's blink timing for `usage`: `(on_ms, cycle_ms)`. Below the
/// target the LED flashes for 10 ms in a cycle that shrinks from 1 s to
/// 100 ms; above it the cycle stays 100 ms and the on time grows from
/// 10 ms to the whole cycle at 100 %.
#[must_use]
pub fn blink_times(usage: u32, cpus: u32) -> (u32, u32) {
    let usage = usage.min(100);
    let target = target_load(cpus);
    if usage < target {
        let off = 990 - 900 * usage / target;
        (10, 10 + off)
    } else {
        let span = (100 - target).max(1);
        let on = 10 + 90 * (usage - target) / span;
        (on.min(100), 100)
    }
}

/// The LED level at `elapsed_ms` for `usage`, at the engine's 100 ms
/// resolution (see the crate docs). `invert` flips it.
#[must_use]
pub fn level(usage: u32, cpus: u32, invert: bool, max: u32, elapsed_ms: u32) -> u32 {
    let (on_ms, cycle_ms) = blink_times(usage, cpus);
    let lit = if cycle_ms > TICK_MS {
        // One tick on, then off for the rest of the cycle, the cycle
        // rounded to whole ticks and never under two.
        let cycle_ticks = cycle_ms.div_ceil(TICK_MS).max(2);
        (elapsed_ms / TICK_MS) % cycle_ticks == 0
    } else {
        // Faster than the engine can blink: show the duty cycle as a
        // level instead.
        let level = max.saturating_mul(on_ms) / cycle_ms;
        return if invert {
            max - level.min(max)
        } else {
            level.min(max)
        };
    };
    if lit != invert {
        max
    } else {
        0
    }
}

/// Parse `invert`: any unsigned number, non-zero meaning on (Linux
/// `kstrtoul` then `!!`).
#[must_use]
pub fn parse_flag(s: &str) -> Option<bool> {
    s.trim().parse::<u64>().ok().map(|v| v != 0)
}
