// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Idle residency histogram (issue #675).
//!
//! Aggregate idle/user ticks hid the structure of the phantom:
//! the BSP was awake 85% of an idle window while APs idled
//! well. A residency histogram shows whether wakes are many
//! short ones (polling) or few long ones (real work), which
//! decides the fix.

/// Residency buckets, log2 microseconds: bucket i holds
/// residencies in [2^i, 2^(i+1)) us, bucket 31 is overflow.
pub const RESIDENCY_BUCKETS: usize = 32;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ResidencyHistogram {
    pub buckets: [u64; RESIDENCY_BUCKETS],
    pub entries: u64,
    pub total_us: u64,
    pub longest_us: u64,
}

impl Default for ResidencyHistogram {
    fn default() -> Self {
        Self {
            buckets: [0; RESIDENCY_BUCKETS],
            entries: 0,
            total_us: 0,
            longest_us: 0,
        }
    }
}

impl ResidencyHistogram {
    pub fn record(&mut self, residency_us: u64) {
        let bucket = if residency_us == 0 {
            0
        } else {
            (63 - residency_us.leading_zeros() as usize).min(RESIDENCY_BUCKETS - 1)
        };
        self.buckets[bucket] = self.buckets[bucket].saturating_add(1);
        self.entries = self.entries.saturating_add(1);
        self.total_us = self.total_us.saturating_add(residency_us);
        self.longest_us = self.longest_us.max(residency_us);
    }

    /// Mean residency in microseconds; 0 when empty.
    pub fn mean_us(&self) -> u64 {
        if self.entries == 0 {
            0
        } else {
            self.total_us / self.entries
        }
    }

    /// Share of entries shorter than `threshold_us`, permille.
    /// A polling wake source shows up as most entries in the
    /// short buckets.
    pub fn short_share_permille(&self, threshold_us: u64) -> u32 {
        if self.entries == 0 || threshold_us == 0 {
            return 0;
        }
        let full_buckets = (63 - threshold_us.leading_zeros() as usize).min(RESIDENCY_BUCKETS);
        let short: u64 = self.buckets[..full_buckets].iter().sum();
        (short.saturating_mul(1000) / self.entries) as u32
    }

    /// Polling signature: most residencies under 100 us while
    /// the system is supposed to be idle.
    pub fn looks_like_polling(&self) -> bool {
        self.entries >= 100 && self.short_share_permille(100) >= 800
    }
}

/// Phantom ratio over a window: awake ticks that should have
/// been idle, as permille of the window. `None` on an empty
/// window rather than a fabricated 0.
pub fn phantom_permille(idle_ticks: u64, awake_ticks: u64) -> Option<u32> {
    let total = idle_ticks.checked_add(awake_ticks)?;
    if total == 0 {
        return None;
    }
    Some((awake_ticks.saturating_mul(1000) / total) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_log2() {
        let mut h = ResidencyHistogram::default();
        h.record(0);
        h.record(1);
        h.record(3);
        h.record(1024);
        assert_eq!(h.buckets[0], 2);
        assert_eq!(h.buckets[1], 1);
        assert_eq!(h.buckets[10], 1);
        assert_eq!(h.longest_us, 1024);
        assert_eq!(h.mean_us(), (0 + 1 + 3 + 1024) / 4);
    }

    #[test]
    fn polling_signature_detected() {
        let mut h = ResidencyHistogram::default();
        for _ in 0..900 {
            h.record(50);
        }
        for _ in 0..100 {
            h.record(50_000);
        }
        assert!(h.looks_like_polling());
        let mut calm = ResidencyHistogram::default();
        for _ in 0..1000 {
            calm.record(50_000);
        }
        assert!(!calm.looks_like_polling());
    }

    #[test]
    fn phantom_ratio_matches_measured_window() {
        // #675 cpu0 run A: 104 idle / 506 awake of ~610.
        let p = phantom_permille(104, 506).expect("window");
        assert!((825..=835).contains(&p), "phantom {p}");
        assert_eq!(phantom_permille(0, 0), None);
    }
}
