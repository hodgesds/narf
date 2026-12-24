// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Idle wake-source accounting (issue #675).
//!
//! The phantom idle time is concentrated on the boot CPU and
//! tickless idle does not reduce it, so the wake source is not
//! the periodic tick. This module is the accounting shape for
//! the next experiment: per-source wake counts plus awake ticks,
//! and the concentration decision over them.

/// What woke an idle CPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WakeSource {
    PeriodicTick,
    DeviceIrq,
    Housekeeping,
    ConsolePoll,
    TimerWheel,
    RcuAdvance,
    Other,
}

/// Per-CPU idle wake accounting over one measurement window.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeAccount {
    pub tick: u64,
    pub irq: u64,
    pub housekeeping: u64,
    pub console: u64,
    pub timer_wheel: u64,
    pub rcu: u64,
    pub other: u64,
    /// Ticks accounted idle in the window.
    pub idle_ticks: u64,
    /// Ticks accounted awake (the phantom, on an idle system).
    pub awake_ticks: u64,
}

impl WakeAccount {
    pub fn record(&mut self, source: WakeSource) {
        let slot = match source {
            WakeSource::PeriodicTick => &mut self.tick,
            WakeSource::DeviceIrq => &mut self.irq,
            WakeSource::Housekeeping => &mut self.housekeeping,
            WakeSource::ConsolePoll => &mut self.console,
            WakeSource::TimerWheel => &mut self.timer_wheel,
            WakeSource::RcuAdvance => &mut self.rcu,
            WakeSource::Other => &mut self.other,
        };
        *slot = slot.saturating_add(1);
    }

    pub fn total_wakes(&self) -> u64 {
        self.tick
            + self.irq
            + self.housekeeping
            + self.console
            + self.timer_wheel
            + self.rcu
            + self.other
    }

    /// Dominant wake source, or `None` when nothing woke.
    pub fn dominant(&self) -> Option<WakeSource> {
        let table = [
            (self.tick, WakeSource::PeriodicTick),
            (self.irq, WakeSource::DeviceIrq),
            (self.housekeeping, WakeSource::Housekeeping),
            (self.console, WakeSource::ConsolePoll),
            (self.timer_wheel, WakeSource::TimerWheel),
            (self.rcu, WakeSource::RcuAdvance),
            (self.other, WakeSource::Other),
        ];
        table
            .iter()
            .filter(|(n, _)| *n > 0)
            .max_by_key(|(n, _)| *n)
            .map(|(_, s)| *s)
    }

    /// Awake share of the window in permille (0..=1000).
    pub fn awake_permille(&self) -> u32 {
        let total = self.idle_ticks + self.awake_ticks;
        if total == 0 {
            return 0;
        }
        (self.awake_ticks.saturating_mul(1000) / total) as u32
    }
}

/// Boot-CPU share of total awake ticks across CPUs, permille.
/// The #675 A/B measured ~550-590 permille on cpu0; anything
/// above an even share by a wide margin is BSP concentration,
/// not a per-CPU wake cost.
pub fn bsp_concentration_permille(accounts: &[WakeAccount]) -> u32 {
    let total: u64 = accounts.iter().map(|a| a.awake_ticks).sum();
    if total == 0 || accounts.is_empty() {
        return 0;
    }
    (accounts[0].awake_ticks.saturating_mul(1000) / total) as u32
}

/// Decision: is the phantom a BSP-concentration problem (spread
/// housekeeping / IRQ affinity) or a uniform per-CPU cost
/// (cheaper wake path)? Concentrated when the BSP carries at
/// least twice its even share.
pub fn is_bsp_concentrated(accounts: &[WakeAccount]) -> bool {
    if accounts.len() < 2 {
        return false;
    }
    let even = 1000 / accounts.len() as u32;
    bsp_concentration_permille(accounts) >= even.saturating_mul(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(awake: u64) -> WakeAccount {
        WakeAccount {
            idle_ticks: 610 - awake.min(610),
            awake_ticks: awake,
            ..Default::default()
        }
    }

    #[test]
    fn measured_ab_shape_is_concentrated() {
        // #675 run A: cpu0 506 phantom, APs 192/127/116.
        let accounts = [account(506), account(192), account(127), account(116)];
        let share = bsp_concentration_permille(&accounts);
        assert!((530..=545).contains(&share), "share {share}");
        assert!(is_bsp_concentrated(&accounts));
        assert_eq!(accounts[0].awake_permille(), 506 * 1000 / 610);
    }

    #[test]
    fn even_spread_is_not_concentrated() {
        let accounts = [account(100), account(110), account(90), account(100)];
        assert!(!is_bsp_concentrated(&accounts));
        assert!(!is_bsp_concentrated(&[account(500)]));
        assert_eq!(bsp_concentration_permille(&[]), 0);
    }

    #[test]
    fn dominant_source_named() {
        let mut a = WakeAccount::default();
        assert_eq!(a.dominant(), None);
        for _ in 0..3 {
            a.record(WakeSource::ConsolePoll);
        }
        a.record(WakeSource::PeriodicTick);
        assert_eq!(a.dominant(), Some(WakeSource::ConsolePoll));
        assert_eq!(a.total_wakes(), 4);
    }
}
// ── Whole-remainder consolidation (#675) ───────────────────────────
//
// The audit pinned the BSP-concentrated idle phantom: with an
// unreliable tick, a CPU holding parked slots busy-spins in
// `idle_wait()` instead of halting, and cpu0 is the CPU that
// holds them. The wake-source accounting, housekeeping
// selection, and residency modules landed; the remainder is the
// decision layer for the fix sketches: when the unreliable-tick
// fallback may halt anyway, how housekeeping spreads off the
// BSP, and when the phantom is declared closed. The spin itself
// defends against dropped ticks stranding sleepers, so every
// rule here is gated on a wake source that cannot be dropped.

/// Whether a CPU in the unreliable-tick fallback may HLT instead
/// of busy-spinning. Halting is safe only when a wake is
/// guaranteed: a reliable tick, a programmed one-shot deadline,
/// or an interrupt source that will fire. Parked slots alone do
/// not guarantee a wake — that is the dropped-tick hazard the
/// spin defends against.
pub fn idle_may_halt(
    tick_reliable: bool,
    oneshot_deadline_programmed: bool,
    wake_irq_armed: bool,
    has_parked_slots: bool,
) -> bool {
    if tick_reliable || oneshot_deadline_programmed || wake_irq_armed {
        return true;
    }
    // No guaranteed wake: halt only when nothing is parked that a
    // dropped tick could strand.
    !has_parked_slots
}

/// Housekeeping spread decision: which CPU takes a housekeeping
/// duty (timer wheel, RCU advancement, parked-slot lifecycle)
/// currently concentrated on the BSP.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HousekeepingPlacement {
    /// Keep on the BSP: the duty is BSP-bound by hardware.
    BspBound,
    /// Move to the least-loaded online CPU.
    LeastLoaded,
    /// Rotate among online CPUs by duty index.
    Rotate,
}

/// Decide housekeeping placement. IRQ-affinity-bound duties stay;
/// everything else spreads once more than one CPU is online.
pub fn housekeeping_placement(
    irq_affinity_bound: bool,
    online_cpus: u32,
    duty_is_periodic: bool,
) -> HousekeepingPlacement {
    if irq_affinity_bound || online_cpus <= 1 {
        HousekeepingPlacement::BspBound
    } else if duty_is_periodic {
        HousekeepingPlacement::Rotate
    } else {
        HousekeepingPlacement::LeastLoaded
    }
}

/// Pick the housekeeping CPU for a rotating duty: duty index
/// modulo online CPUs, never the BSP alone when others exist.
pub fn housekeeping_cpu(duty_index: u32, online_cpus: u32) -> u32 {
    if online_cpus == 0 {
        return 0;
    }
    duty_index % online_cpus
}

/// Phantom verdict: the idle phantom is closed when the BSP
/// concentration and the aggregate awake ratio both fall to the
/// level the APs already showed in the A/B experiment. Ratios
/// are permille of the idle window.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PhantomVerdict {
    Closed,
    StillConcentrated,
    StillAwake,
}

/// Awake permille at or below which an idle CPU counts as
/// actually idle (the APs sat near a fifth of the window awake
/// under TCG; the BSP was near six sevenths).
pub const IDLE_AWAKE_PERMILLE_MAX: u32 = 250;

/// BSP share of total phantom permille at or below which the
/// concentration counts as spread (parity across 4 CPUs is 250;
/// the measured concentration was over half).
pub const BSP_PHANTOM_SHARE_PERMILLE_MAX: u32 = 350;

/// Decide the phantom verdict from a fresh idle-window sample.
pub fn phantom_verdict(bsp_awake_permille: u32, bsp_phantom_share_permille: u32) -> PhantomVerdict {
    if bsp_phantom_share_permille > BSP_PHANTOM_SHARE_PERMILLE_MAX {
        PhantomVerdict::StillConcentrated
    } else if bsp_awake_permille > IDLE_AWAKE_PERMILLE_MAX {
        PhantomVerdict::StillAwake
    } else {
        PhantomVerdict::Closed
    }
}

/// Whether `nohz_idle` is expected to help a given wake profile:
/// tickless idle only removes tick wakes, so it helps only when
/// the tick is a material share of wakes. The A/B experiment
/// showed it does not help the BSP phantom, whose wakes are not
/// the tick.
pub fn nohz_expected_to_help(tick_wake_share_permille: u32) -> bool {
    tick_wake_share_permille > 200
}

#[cfg(test)]
mod lane9_idle_remainder_tests {
    use super::*;

    #[test]
    fn halt_gate() {
        assert!(idle_may_halt(true, false, false, true));
        assert!(idle_may_halt(false, true, false, true));
        assert!(!idle_may_halt(false, false, false, true));
        assert!(idle_may_halt(false, false, false, false));
    }

    #[test]
    fn housekeeping_spread() {
        assert_eq!(
            housekeeping_placement(true, 4, true),
            HousekeepingPlacement::BspBound
        );
        assert_eq!(
            housekeeping_placement(false, 4, true),
            HousekeepingPlacement::Rotate
        );
        assert_eq!(
            housekeeping_placement(false, 4, false),
            HousekeepingPlacement::LeastLoaded
        );
        assert_eq!(housekeeping_cpu(5, 4), 1);
        assert_eq!(housekeeping_cpu(5, 0), 0);
    }

    #[test]
    fn phantom_verdicts() {
        assert_eq!(phantom_verdict(850, 570), PhantomVerdict::StillConcentrated);
        assert_eq!(phantom_verdict(400, 300), PhantomVerdict::StillAwake);
        assert_eq!(phantom_verdict(200, 300), PhantomVerdict::Closed);
        assert!(!nohz_expected_to_help(50));
        assert!(nohz_expected_to_help(500));
    }
}

// ── Closes-whole consumer wiring (#675) ─────────────────────────────
// The idle path consumes the halt gate, housekeeping spread and
// phantom verdict as one plan: halt only with a guaranteed wake,
// spread housekeeping off the BSP, and judge a fresh idle-window
// sample against the A/B thresholds. The fresh sample itself is
// Daniel-side/CI, named not faked.

/// Idle consumer plan for one CPU/duty/sample.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IdleConsumerPlan {
    /// This CPU may HLT instead of busy-spinning.
    pub may_halt: bool,
    /// Where the housekeeping duty runs.
    pub placement: HousekeepingPlacement,
    /// CPU a rotating duty lands on.
    pub housekeeping_cpu: u32,
    /// Phantom verdict for the sampled window.
    pub phantom: PhantomVerdict,
    /// `nohz_idle` is expected to help this wake profile.
    pub nohz_helps: bool,
}

/// Build the idle consumer plan.
#[allow(clippy::too_many_arguments)]
pub fn idle_consumer_plan(
    tick_reliable: bool,
    oneshot_deadline_programmed: bool,
    wake_irq_armed: bool,
    has_parked_slots: bool,
    irq_affinity_bound: bool,
    online_cpus: u32,
    duty_is_periodic: bool,
    duty_index: u32,
    bsp_awake_permille: u32,
    bsp_phantom_share_permille: u32,
    tick_wake_share_permille: u32,
) -> IdleConsumerPlan {
    IdleConsumerPlan {
        may_halt: idle_may_halt(
            tick_reliable,
            oneshot_deadline_programmed,
            wake_irq_armed,
            has_parked_slots,
        ),
        placement: housekeeping_placement(irq_affinity_bound, online_cpus, duty_is_periodic),
        housekeeping_cpu: housekeeping_cpu(duty_index, online_cpus),
        phantom: phantom_verdict(bsp_awake_permille, bsp_phantom_share_permille),
        nohz_helps: nohz_expected_to_help(tick_wake_share_permille),
    }
}

#[cfg(test)]
mod closes_idle_wiring_tests {
    use super::*;

    #[test]
    fn consumer_plan_halts_spreads_and_judges() {
        // Guaranteed wake + periodic duty: halt, rotate off BSP,
        // phantom closed at AP-like ratios, nohz not the lever.
        let plan = idle_consumer_plan(false, true, false, true, false, 4, true, 5, 200, 300, 50);
        assert!(plan.may_halt);
        assert_eq!(plan.placement, HousekeepingPlacement::Rotate);
        assert_eq!(plan.housekeeping_cpu, 1);
        assert_eq!(plan.phantom, PhantomVerdict::Closed);
        assert!(!plan.nohz_helps);
        // No guaranteed wake with parked slots: spin stays, and a
        // BSP-concentrated sample keeps the verdict open.
        let plan = idle_consumer_plan(false, false, false, true, false, 4, true, 0, 850, 570, 50);
        assert!(!plan.may_halt);
        assert_eq!(plan.phantom, PhantomVerdict::StillConcentrated);
    }
}
