// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `cpu` trigger maths, shared by the module and the smokes.

/// Most per-CPU triggers registered (`cpu0` … `cpu63`).
pub const MAX_CPU_TRIGGERS: u32 = 64;

/// A CPU is busy over a sample when it was online and idled for less
/// than half of it.
#[must_use]
pub fn busy(online: bool, idle_ns: u64, wall_ns: u64) -> bool {
    online && wall_ns > 0 && idle_ns.saturating_mul(2) < wall_ns
}

/// The `cpu` (all CPUs) level: `busy * max / cpus` (Linux
/// `total_activate * LED_FULL / num_present_cpus()`).
#[must_use]
pub fn all_level(busy: u32, cpus: u32, max: u32) -> u32 {
    let cpus = cpus.max(1);
    (u64::from(busy.min(cpus)) * u64::from(max) / u64::from(cpus)) as u32
}

/// Write `cpuN` into `buf`, returning the name's bytes.
pub fn trigger_name(cpu: u32, buf: &mut [u8; 16]) -> &[u8] {
    buf[..3].copy_from_slice(b"cpu");
    let mut digits = [0u8; 10];
    let mut n = cpu;
    let mut len = 0;
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        buf[3 + i] = digits[len - 1 - i];
    }
    &buf[..3 + len]
}
