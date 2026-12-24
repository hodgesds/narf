// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Stressor-family coverage accounting (issue #659).
//!
//! The programme expands stressor coverage to the wider
//! core-API surface. This module names those families, maps a
//! stressor name to its family, and reports the families a given
//! roster never exercises — the gap list the expansion work
//! closes one family at a time.

/// Core-API family a stressor exercises.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StressorFamily {
    Futex,
    EventIo,
    FdOps,
    ZeroCopy,
    SysvIpc,
    SignalsTimers,
    FsChurn,
    Memory,
    Scheduler,
    Network,
    /// Name not recognised: counted, never silently dropped.
    Unknown,
}

/// Every family the programme wants covered, in report order.
pub const REQUIRED_FAMILIES: &[StressorFamily] = &[
    StressorFamily::Futex,
    StressorFamily::EventIo,
    StressorFamily::FdOps,
    StressorFamily::ZeroCopy,
    StressorFamily::SysvIpc,
    StressorFamily::SignalsTimers,
    StressorFamily::FsChurn,
    StressorFamily::Memory,
    StressorFamily::Scheduler,
    StressorFamily::Network,
];

/// Map a stress-ng stressor name to its family by the syscall
/// surface it drives. Prefix matching covers the numbered
/// variants (`futex`, `futex-wake`, ...).
pub fn family_of(name: &str) -> StressorFamily {
    use StressorFamily::*;
    let table: &[(&str, StressorFamily)] = &[
        ("futex", Futex),
        ("epoll", EventIo),
        ("eventfd", EventIo),
        ("timerfd", EventIo),
        ("signalfd", EventIo),
        ("poll", EventIo),
        ("dup", FdOps),
        ("fcntl", FdOps),
        ("close", FdOps),
        ("sendfile", ZeroCopy),
        ("splice", ZeroCopy),
        ("copy-file", ZeroCopy),
        ("shm", SysvIpc),
        ("msg", SysvIpc),
        ("sem", SysvIpc),
        ("signal", SignalsTimers),
        ("timer", SignalsTimers),
        ("alarm", SignalsTimers),
        ("dentry", FsChurn),
        ("dir", FsChurn),
        ("rename", FsChurn),
        ("unlink", FsChurn),
        ("mmap", Memory),
        ("brk", Memory),
        ("malloc", Memory),
        ("sched", Scheduler),
        ("fork", Scheduler),
        ("clone", Scheduler),
        ("sock", Network),
        ("udp", Network),
        ("tcp", Network),
    ];
    // Longest prefix wins so `signalfd` is EventIo, not signals.
    let mut best: Option<(usize, StressorFamily)> = None;
    for (prefix, family) in table {
        if name.starts_with(prefix) && best.is_none_or(|(len, _)| prefix.len() > len) {
            best = Some((prefix.len(), *family));
        }
    }
    best.map_or(Unknown, |(_, family)| family)
}

/// Families from [`REQUIRED_FAMILIES`] that no stressor in
/// `roster` exercises, written into `out`; returns the count.
/// Unknown stressors cover nothing.
pub fn uncovered_families(roster: &[&str], out: &mut [StressorFamily]) -> usize {
    let mut covered = [false; 16];
    for name in roster {
        covered[family_of(name) as usize] = true;
    }
    let mut n = 0;
    for family in REQUIRED_FAMILIES {
        if !covered[*family as usize] && n < out.len() {
            out[n] = *family;
            n += 1;
        }
    }
    n
}

/// Coverage as a percentage of required families, for the sweep
/// report header. An empty roster is 0, never 100.
pub fn coverage_percent(roster: &[&str]) -> u32 {
    let mut buf = [StressorFamily::Unknown; 16];
    let missing = uncovered_families(roster, &mut buf);
    let total = REQUIRED_FAMILIES.len() as u32;
    (total - missing as u32) * 100 / total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_classifies() {
        assert_eq!(family_of("signalfd"), StressorFamily::EventIo);
        assert_eq!(family_of("signal"), StressorFamily::SignalsTimers);
        assert_eq!(family_of("futex-wake"), StressorFamily::Futex);
        assert_eq!(family_of("timerfd"), StressorFamily::EventIo);
        assert_eq!(family_of("frobnicate"), StressorFamily::Unknown);
    }

    #[test]
    fn gaps_are_named() {
        let roster = ["futex", "epoll", "mmapfork"];
        let mut buf = [StressorFamily::Unknown; 16];
        let n = uncovered_families(&roster, &mut buf);
        assert_eq!(n, REQUIRED_FAMILIES.len() - 3);
        assert!(buf[..n].contains(&StressorFamily::SysvIpc));
        assert!(!buf[..n].contains(&StressorFamily::Futex));
        assert_eq!(coverage_percent(&roster), 30);
        assert_eq!(coverage_percent(&[]), 0);
    }

    #[test]
    fn full_roster_covers_all() {
        let roster = [
            "futex", "epoll", "dup", "splice", "shm", "signal", "dentry", "mmap", "sched",
            "sockpair",
        ];
        assert_eq!(coverage_percent(&roster), 100);
    }
}
