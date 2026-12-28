// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Multi-RTC index registry (#4115 slice 2 core).
//!
//! Linux `drivers/rtc/class.c` allocates each RTC the lowest free
//! `rtc<N>` index from an IDR, publishes `/sys/class/rtc/rtc<N>`
//! and `/dev/rtc<N>`, and keeps `hctosys` bound to the configured
//! index (rtc0 by default) regardless of later registrations.
//! NARF's class was a single rtc0 slot; the DS1307-family and
//! PCF8523 codecs and secondary sysfs publication have landed.
//! This module is the allocation core the class and the I2C bind
//! share: lowest-free index allocation, name formatting, and the
//! hctosys binding rule. The `/dev/rtc<N>` node creation and the
//! I2C client bind remain the #4115 remainder.

use alloc::string::String;
use narf_lib::tcb_arena::TcbVec;

/// Most RTCs tracked at once (a board has a handful).
pub const MAX_RTCS: usize = 16;

/// One registered RTC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtcEntry {
    /// Allocated index: this is `rtc<index>`.
    pub index: u32,
    /// Driver/chip name for the sysfs `name` attribute.
    pub name: String,
    /// Whether the hardware can raise a wake alarm.
    pub wakealarm: bool,
}

impl RtcEntry {
    /// Sysfs class path, e.g. `/sys/class/rtc/rtc1`.
    pub fn sysfs_path(&self) -> String {
        alloc::format!("/sys/class/rtc/rtc{}", self.index)
    }

    /// Device node path, e.g. `/dev/rtc1`.
    pub fn dev_path(&self) -> String {
        alloc::format!("/dev/rtc{}", self.index)
    }
}

/// The RTC index registry.
#[derive(Clone, Debug, Default)]
pub struct RtcRegistry {
    entries: TcbVec<RtcEntry>,
    hctosys_index: u32,
}

impl RtcRegistry {
    /// Empty registry, hctosys bound to rtc0 as Linux defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an RTC, allocating the lowest free index.
    /// `None` when the registry is full or the name is empty.
    pub fn register(&mut self, name: &str, wakealarm: bool) -> Option<u32> {
        if name.is_empty() || self.entries.len() >= MAX_RTCS {
            return None;
        }
        let mut index = 0u32;
        while self.entries.iter().any(|e| e.index == index) {
            index += 1;
        }
        self.entries.push(RtcEntry {
            index,
            name: String::from(name),
            wakealarm,
        });
        Some(index)
    }

    /// Unregister `rtc<index>`; its index becomes reusable, as
    /// with Linux's IDR. Returns whether an entry was removed.
    pub fn unregister(&mut self, index: u32) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.index != index);
        self.entries.len() != before
    }

    /// Look up an entry by index.
    pub fn get(&self, index: u32) -> Option<&RtcEntry> {
        self.entries.iter().find(|e| e.index == index)
    }

    /// All entries, registration order.
    pub fn entries(&self) -> &[RtcEntry] {
        &self.entries
    }

    /// Bind hctosys to `rtc<index>` (the `rtc.hctosys` boot
    /// parameter). The index need not be registered yet, matching
    /// Linux, where the parameter is parsed before drivers probe.
    pub fn set_hctosys_index(&mut self, index: u32) {
        self.hctosys_index = index;
    }

    /// The index hctosys reads at boot.
    pub const fn hctosys_index(&self) -> u32 {
        self.hctosys_index
    }

    /// Is `rtc<index>` the hctosys source? Only that entry
    /// publishes `hctosys=1` in sysfs.
    pub const fn is_hctosys(&self, index: u32) -> bool {
        index == self.hctosys_index
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowest_free_allocation_and_reuse() {
        let mut r = RtcRegistry::new();
        assert_eq!(r.register("rtc_cmos", true), Some(0));
        assert_eq!(r.register("ds3231", true), Some(1));
        assert_eq!(r.register("pcf8523", false), Some(2));
        assert!(r.unregister(1));
        assert_eq!(r.register("rv8803", false), Some(1), "index reused");
        assert!(!r.unregister(9));
    }

    #[test]
    fn paths_and_hctosys() {
        let mut r = RtcRegistry::new();
        r.register("rtc_cmos", true);
        let second = r.register("ds1307", false).expect("second");
        let entry = r.get(second).expect("entry");
        assert_eq!(entry.sysfs_path(), "/sys/class/rtc/rtc1");
        assert_eq!(entry.dev_path(), "/dev/rtc1");
        assert!(r.is_hctosys(0));
        assert!(!r.is_hctosys(1));
        r.set_hctosys_index(1);
        assert!(r.is_hctosys(1));
    }

    #[test]
    fn capacity_and_empty_name() {
        let mut r = RtcRegistry::new();
        assert_eq!(r.register("", false), None);
        for _ in 0..MAX_RTCS {
            assert!(r.register("rtc", false).is_some());
        }
        assert_eq!(r.register("one-too-many", false), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
pub mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_rtc_registry() -> TestResult {
        let mut r = RtcRegistry::new();
        if r.register("rtc_cmos", true) != Some(0)
            || r.register("ds3231", true) != Some(1)
            || !r.is_hctosys(0)
        {
            return TestResult::Fail("rtc index allocation wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("time/rtc", smoke_rtc_registry);
}
