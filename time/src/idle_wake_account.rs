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
