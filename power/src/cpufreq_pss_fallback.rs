// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cpufreq ACPI _PSS fallback selection (Refs #2932).
//!
//! The sequenced plan is vendor-first per hardware, `_PSS`
//! fallback, SCMI for aarch64 — the Linux order. When no
//! vendor driver (amd-pstate, intel_pstate, cppc) binds, the
//! ACPI `_PSS` performance-state table is the fallback: each
//! entry carries a frequency, power, transition latency, and
//! the control/status values written to `_PCT` registers.
//! Firmware tables are routinely imperfect — unsorted,
//! duplicated frequencies, zero latencies, states above the
//! `_PPC` limit — and Linux `acpi-cpufreq` sanitises all of
//! it before registering the policy.
//!
//! This module is that sanitisation + selection, pure: given
//! the raw `_PSS` entries and the `_PPC` limit, it produces
//! the validated frequency table the governor may use and
//! decides target-state selection for a requested frequency.
//! The ACPI wiring slice feeds it parsed tables.

/// One raw `_PSS` entry as firmware presented it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PssEntry {
    /// Core frequency in MHz.
    pub freq_mhz: u32,
    /// Power dissipation in mW (0 = unknown).
    pub power_mw: u32,
    /// Transition latency in microseconds.
    pub latency_us: u32,
    /// Value written to the control register to enter.
    pub control: u32,
    /// Value read back from the status register when active.
    pub status: u32,
}

/// Maximum performance states retained.
pub const MAX_PSS_STATES: usize = 32;

/// Why the _PSS table cannot be used at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PssError {
    /// No entries presented.
    Empty,
    /// Every entry was invalid (zero frequency).
    NoValidStates,
    /// `_PPC` limit excludes every state.
    AllAboveLimit,
}

/// Sanitised frequency table, ascending by frequency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PssTable {
    states: [Option<PssEntry>; MAX_PSS_STATES],
    len: usize,
}

impl PssTable {
    /// Sanitise raw entries under a `_PPC` limit.
    ///
    /// `ppc_limit` is the index of the highest-performance
    /// state firmware currently allows (states are presented
    /// highest-first in `_PSS`, so entries before the limit
    /// index are excluded); `None` means no limit. Zero-
    /// frequency entries drop, duplicate frequencies keep the
    /// lowest-latency entry, and the result is sorted
    /// ascending for the governor.
    pub fn sanitise(entries: &[PssEntry], ppc_limit: Option<usize>) -> Result<Self, PssError> {
        if entries.is_empty() {
            return Err(PssError::Empty);
        }
        let allowed = match ppc_limit {
            Some(limit) => entries.get(limit..).unwrap_or(&[]),
            None => entries,
        };
        if allowed.is_empty() {
            return Err(PssError::AllAboveLimit);
        }
        let mut table = Self {
            states: [None; MAX_PSS_STATES],
            len: 0,
        };
        for entry in allowed {
            if entry.freq_mhz == 0 {
                continue;
            }
            // Duplicate frequency: keep the faster transition.
            let mut duplicate = false;
            for slot in table.states[..table.len].iter_mut().flatten() {
                if slot.freq_mhz == entry.freq_mhz {
                    if entry.latency_us < slot.latency_us {
                        *slot = *entry;
                    }
                    duplicate = true;
                    break;
                }
            }
            if duplicate {
                continue;
            }
            if table.len < MAX_PSS_STATES {
                table.states[table.len] = Some(*entry);
                table.len += 1;
            }
        }
        if table.len == 0 {
            return Err(PssError::NoValidStates);
        }
        // Insertion sort ascending by frequency (<= 32 states).
        for i in 1..table.len {
            let mut j = i;
            while j > 0 {
                let prev = table.states[j - 1].unwrap();
                let cur = table.states[j].unwrap();
                if prev.freq_mhz <= cur.freq_mhz {
                    break;
                }
                table.states[j - 1] = Some(cur);
                table.states[j] = Some(prev);
                j -= 1;
            }
        }
        Ok(table)
    }

    /// States ascending by frequency.
    pub fn states(&self) -> impl Iterator<Item = PssEntry> + '_ {
        self.states[..self.len].iter().filter_map(|s| *s)
    }

    /// Number of states.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the table is empty (never after sanitise).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Lowest frequency in the table (MHz).
    pub fn min_freq_mhz(&self) -> u32 {
        self.states().next().map(|s| s.freq_mhz).unwrap_or(0)
    }

    /// Highest frequency in the table (MHz).
    pub fn max_freq_mhz(&self) -> u32 {
        self.states().last().map(|s| s.freq_mhz).unwrap_or(0)
    }

    /// Worst transition latency in the table, for the
    /// governor's latency constraint.
    pub fn max_latency_us(&self) -> u32 {
        self.states().map(|s| s.latency_us).max().unwrap_or(0)
    }

    /// Select the state for a target frequency: the lowest
    /// state at or above the target (never undershoot a
    /// governor request), saturating at the table maximum.
    pub fn select(&self, target_mhz: u32) -> PssEntry {
        for state in self.states() {
            if state.freq_mhz >= target_mhz {
                return state;
            }
        }
        self.states().last().unwrap()
    }

    /// Identify the current state from a status-register read;
    /// `None` when firmware reports a value no state claims
    /// (transition in progress or a foreign driver moved it).
    pub fn state_for_status(&self, status: u32) -> Option<PssEntry> {
        self.states().find(|s| s.status == status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(freq: u32, latency: u32) -> PssEntry {
        PssEntry {
            freq_mhz: freq,
            power_mw: 0,
            latency_us: latency,
            control: freq,
            status: freq,
        }
    }

    #[test]
    fn sanitise_sorts_and_drops_zero() {
        // Firmware order: highest first, with a zero entry.
        let table =
            PssTable::sanitise(&[entry(3000, 10), entry(0, 0), entry(800, 5)], None).unwrap();
        let freqs: alloc::vec::Vec<u32> = table.states().map(|s| s.freq_mhz).collect();
        assert_eq!(freqs, alloc::vec![800, 3000]);
        assert_eq!(table.min_freq_mhz(), 800);
        assert_eq!(table.max_freq_mhz(), 3000);
        assert_eq!(table.max_latency_us(), 10);
        assert!(!table.is_empty());
    }

    #[test]
    fn ppc_limit_excludes_high_states() {
        let entries = [entry(3000, 10), entry(2000, 8), entry(800, 5)];
        let table = PssTable::sanitise(&entries, Some(1)).unwrap();
        assert_eq!(table.max_freq_mhz(), 2000);
        assert_eq!(
            PssTable::sanitise(&entries, Some(3)),
            Err(PssError::AllAboveLimit)
        );
    }

    #[test]
    fn duplicate_frequency_keeps_lowest_latency() {
        let table = PssTable::sanitise(&[entry(2000, 50), entry(2000, 10)], None).unwrap();
        assert_eq!(table.len(), 1);
        assert_eq!(table.states().next().unwrap().latency_us, 10);
    }

    #[test]
    fn empty_and_all_invalid_rejected() {
        assert_eq!(PssTable::sanitise(&[], None), Err(PssError::Empty));
        assert_eq!(
            PssTable::sanitise(&[entry(0, 0)], None),
            Err(PssError::NoValidStates)
        );
    }

    #[test]
    fn select_never_undershoots_and_saturates() {
        let table =
            PssTable::sanitise(&[entry(800, 5), entry(2000, 8), entry(3000, 10)], None).unwrap();
        assert_eq!(table.select(100).freq_mhz, 800);
        assert_eq!(table.select(1500).freq_mhz, 2000);
        assert_eq!(table.select(2000).freq_mhz, 2000);
        assert_eq!(table.select(9999).freq_mhz, 3000);
    }

    #[test]
    fn status_readback_identifies_state() {
        let table = PssTable::sanitise(&[entry(800, 5), entry(2000, 8)], None).unwrap();
        assert_eq!(table.state_for_status(2000).unwrap().freq_mhz, 2000);
        assert_eq!(table.state_for_status(1234), None);
    }
}
