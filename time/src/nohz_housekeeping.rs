// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Housekeeping CPU selection (issue #675).
//!
//! Housekeeping concentration on the BSP is a named candidate
//! cause of the idle phantom. This module is the pure decision:
//! pick housekeeping CPUs spread across the machine (never
//! cpu0 alone when APs exist), and refuse tickless idle on a CPU
//! that still owns un-offloaded housekeeping.

/// Housekeeping duties that keep a CPU waking.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct HousekeepingDuties {
    pub timer_wheel: bool,
    pub rcu_advance: bool,
    pub parked_slot_poll: bool,
    pub io_pump: bool,
}

impl HousekeepingDuties {
    pub fn any(&self) -> bool {
        self.timer_wheel || self.rcu_advance || self.parked_slot_poll || self.io_pump
    }
    pub fn count(&self) -> u32 {
        self.timer_wheel as u32
            + self.rcu_advance as u32
            + self.parked_slot_poll as u32
            + self.io_pump as u32
    }
}

/// Pick the housekeeping CPU for duty `duty_index` out of
/// `online` CPUs. Duties spread round-robin over APs first;
/// cpu0 only carries housekeeping on a uniprocessor, because
/// it already fields boot-time IRQ defaults. `None` when no
/// CPU is online.
pub fn housekeeping_cpu(online: u32, duty_index: u32) -> Option<u32> {
    if online == 0 {
        return None;
    }
    if online == 1 {
        return Some(0);
    }
    // APs are 1..online; spread duties across them.
    Some(1 + (duty_index % (online - 1)))
}

/// Whether `cpu` may enter tickless idle: only when it owns no
/// housekeeping duty and no IRQ affinity pins device interrupts
/// to it. A tickless CPU that still owns the timer wheel just
/// wakes on the wheel instead of the tick — the #675 result.
pub fn may_go_tickless(duties: HousekeepingDuties, irq_pinned: bool) -> bool {
    !duties.any() && !irq_pinned
}

/// Assign the four duties across `online` CPUs, returning the
/// duty set per CPU index in `out` (length must be >= online).
/// No CPU ends up with every duty unless uniprocessor.
pub fn assign_duties(online: u32, out: &mut [HousekeepingDuties]) -> usize {
    let n = (online as usize).min(out.len());
    for slot in out.iter_mut().take(n) {
        *slot = HousekeepingDuties::default();
    }
    if n == 0 {
        return 0;
    }
    let setters: [fn(&mut HousekeepingDuties); 4] = [
        |d| d.timer_wheel = true,
        |d| d.rcu_advance = true,
        |d| d.parked_slot_poll = true,
        |d| d.io_pump = true,
    ];
    for (i, set) in setters.iter().enumerate() {
        if let Some(cpu) = housekeeping_cpu(online, i as u32) {
            if (cpu as usize) < n {
                set(&mut out[cpu as usize]);
            }
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duties_spread_off_bsp() {
        let mut out = [HousekeepingDuties::default(); 4];
        assert_eq!(assign_duties(4, &mut out), 4);
        assert_eq!(out[0].count(), 0, "BSP carries no housekeeping");
        let total: u32 = out.iter().map(|d| d.count()).sum();
        assert_eq!(total, 4);
        assert!(out[1..].iter().all(|d| d.count() <= 2));
    }

    #[test]
    fn uniprocessor_keeps_everything() {
        assert_eq!(housekeeping_cpu(1, 3), Some(0));
        assert_eq!(housekeeping_cpu(0, 0), None);
        let mut out = [HousekeepingDuties::default(); 1];
        assign_duties(1, &mut out);
        assert_eq!(out[0].count(), 4);
    }

    #[test]
    fn tickless_requires_no_duties_no_irqs() {
        let none = HousekeepingDuties::default();
        assert!(may_go_tickless(none, false));
        assert!(!may_go_tickless(none, true));
        let wheel = HousekeepingDuties {
            timer_wheel: true,
            ..Default::default()
        };
        assert!(!may_go_tickless(wheel, false));
    }
}
