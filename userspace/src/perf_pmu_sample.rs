// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/linux/perf_event.h (GPL-2.0)
// - arch/x86/events/amd/ibs.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The fields of a sample that the PMU itself
// fills in (struct perf_sample_data) are adapted from those files.

//! What a PMU tells of a sample besides that one is due (`perf_sample_data`
//! with its `sample_flags`): the exact instruction, its memory access, the
//! branches taken before it, and raw registers. A field that the PMU says nothing of has the value that
//! `perf_prepare_sample` gives it.

#[cfg(target_arch = "x86_64")]
use narf_arch::x86_64::pmu_ibs::IbsSample;
#[cfg(target_arch = "x86_64")]
use narf_arch::x86_64::pmu_lbr::{BranchStack, MAX_BRANCHES};
#[cfg(not(target_arch = "x86_64"))]
const MAX_BRANCHES: usize = 1;

/// The most bytes of `PERF_SAMPLE_RAW` that a PMU has.
#[cfg(target_arch = "x86_64")]
const RAW_BYTES: usize = 4 * IbsSample::RAW_WORDS;
#[cfg(not(target_arch = "x86_64"))]
const RAW_BYTES: usize = 8;

/// `PERF_MEM_NA`.
const MEM_NA: u64 = 1 | (1 << 5) | (1 << 19) | (1 << 24) | (1 << 26) | (0xf << 33);

const HAS_IP: u32 = 1 << 0;
const HAS_MEMORY: u32 = 1 << 1;
const HAS_BRANCHES: u32 = 1 << 2;

/// A PMU's part of a sample. All-zero bytes are one that says nothing.
#[derive(Clone, Copy, Debug)]
pub(super) struct PmuSample {
    /// `HAS_*`.
    known: u32,
    raw_bytes: u32,
    ip: u64,
    addr: u64,
    phys_addr: u64,
    data_src: u64,
    /// `perf_sample_weight`: `var1_dw`, `var2_w`.
    latency: u32,
    retire_latency: u16,
    raw: [u8; RAW_BYTES],
    branch_count: u32,
    /// `struct perf_branch_entry`: from, to and the flags.
    branches: [[u64; 3]; MAX_BRANCHES],
}

impl PmuSample {
    pub(super) const NONE: Self = Self {
        known: 0,
        raw_bytes: 0,
        ip: 0,
        addr: 0,
        phys_addr: 0,
        data_src: 0,
        latency: 0,
        retire_latency: 0,
        raw: [0; RAW_BYTES],
        branch_count: 0,
        branches: [[0; 3]; MAX_BRANCHES],
    };

    /// `perf_ibs_parse_ld_st_data` and `perf_sample_save_raw_data`. NMI-safe.
    #[cfg(target_arch = "x86_64")]
    pub(super) fn of_ibs(ibs: &IbsSample) -> Self {
        let mut sample = Self::NONE;
        if let Some(ip) = ibs.ip {
            sample.known |= HAS_IP;
            sample.ip = ip;
        }
        if let Some(memory) = &ibs.memory {
            sample.known |= HAS_MEMORY;
            sample.data_src = memory.data_src;
            sample.addr = memory.addr.unwrap_or(0);
            sample.phys_addr = memory.phys_addr.unwrap_or(0);
            if let Some((miss, retire)) = memory.latency {
                sample.latency = u32::from(miss);
                sample.retire_latency = retire;
            }
        }
        let words = &ibs.raw[..ibs.raw_words.min(ibs.raw.len())];
        for (bytes, word) in sample.raw.chunks_exact_mut(4).zip(words) {
            bytes.copy_from_slice(&word.to_ne_bytes());
        }
        sample.raw_bytes = 4 * words.len() as u32;
        sample
    }

    /// `perf_sample_save_brstack`. NMI-safe.
    #[cfg(target_arch = "x86_64")]
    pub(super) fn of_branches(stack: &BranchStack) -> Self {
        let mut sample = Self::NONE;
        sample.known = HAS_BRANCHES;
        let entries = stack.entries();
        for (branch, entry) in sample.branches.iter_mut().zip(entries) {
            *branch = [entry.from, entry.to, entry.flags];
        }
        sample.branch_count = entries.len() as u32;
        sample
    }

    /// `PERF_SAMPLE_BRANCH_STACK`, the last branch first, if the PMU recorded
    /// any for the sample's event or another one of the same interrupt.
    pub(super) fn branches(&self) -> Option<&[[u64; 3]]> {
        (self.known & HAS_BRANCHES != 0)
            .then(|| &self.branches[..(self.branch_count as usize).min(MAX_BRANCHES)])
    }

    /// The sampled instruction, if the PMU knows it (`PERF_EFLAGS_EXACT`).
    pub(super) fn precise_ip(&self) -> Option<u64> {
        (self.known & HAS_IP != 0).then_some(self.ip)
    }

    /// `PERF_SAMPLE_ADDR`.
    pub(super) fn addr(&self) -> u64 {
        self.addr
    }

    /// `PERF_SAMPLE_PHYS_ADDR`.
    pub(super) fn phys_addr(&self) -> u64 {
        self.phys_addr
    }

    /// `PERF_SAMPLE_DATA_SRC`.
    pub(super) fn data_src(&self) -> u64 {
        if self.known & HAS_MEMORY != 0 {
            self.data_src
        } else {
            MEM_NA
        }
    }

    /// `PERF_SAMPLE_WEIGHT`, or `PERF_SAMPLE_WEIGHT_STRUCT` with all of its
    /// fields.
    pub(super) fn weight(&self, all: bool) -> u64 {
        let retire = if all {
            u64::from(self.retire_latency) << 32
        } else {
            0
        };
        u64::from(self.latency) | retire
    }

    /// `PERF_SAMPLE_RAW`, empty without any.
    pub(super) fn raw(&self) -> &[u8] {
        &self.raw[..(self.raw_bytes as usize).min(RAW_BYTES)]
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// perf_sample_data_init and perf_prepare_sample: what a sample says of
    /// which the PMU says nothing.
    fn smoke_perf_pmu_sample_defaults() -> TestResult {
        let none = PmuSample::NONE;
        if none.precise_ip().is_some()
            || none.addr() != 0
            || none.phys_addr() != 0
            || none.weight(true) != 0
            || !none.raw().is_empty()
        {
            return TestResult::Fail("a PMU that says nothing said something");
        }
        // PERF_MEM_S(OP, NA) | (LVL, NA) | (SNOOP, NA) | (LOCK, NA) | (TLB, NA)
        // | (LVLNUM, NA).
        if none.data_src() != 0x1e_0508_0021 {
            return TestResult::Fail("PERF_MEM_NA");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf_pmus", smoke_perf_pmu_sample_defaults);

    /// The fields of an IBS sample, and struct perf_ibs_data as its raw bytes.
    #[cfg(target_arch = "x86_64")]
    fn smoke_perf_ibs_sample_fields() -> TestResult {
        use narf_arch::x86_64::pmu_ibs::IbsMemory;
        let mut raw = [0u32; IbsSample::RAW_WORDS];
        raw[..3].copy_from_slice(&[0x81f, 0x1234_5678, 0x9abc_def0]);
        let sample = PmuSample::of_ibs(&IbsSample {
            ip: Some(0x40_1000),
            memory: Some(IbsMemory {
                data_src: 0x2a,
                latency: Some((300, 77)),
                addr: Some(0x7000),
                phys_addr: None,
            }),
            raw,
            raw_words: 3,
        });
        if sample.precise_ip() != Some(0x40_1000)
            || sample.addr() != 0x7000
            || sample.phys_addr() != 0
            || sample.data_src() != 0x2a
            || sample.weight(false) != 300
            || sample.weight(true) != 300 | (77 << 32)
        {
            return TestResult::Fail("the memory access of an IBS sample");
        }
        let expected: [u8; 12] = [
            0x1f, 0x08, 0, 0, 0x78, 0x56, 0x34, 0x12, 0xf0, 0xde, 0xbc, 0x9a,
        ];
        if sample.raw() != expected {
            return TestResult::Fail("the raw registers of an IBS sample");
        }
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("userspace/perf_pmus", smoke_perf_ibs_sample_fields);
}
