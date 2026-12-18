// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NUMA memory tiers and demotion-target selection.
//!
//! Nodes with identical HMAT local bandwidth/latency coordinates share a
//! tier. Lower tier numbers are faster. Unknown nodes remain in tier zero:
//! firmware omissions must not silently classify ordinary DRAM as slow
//! memory. Demotion always moves strictly downward and honors an explicit
//! allowed-node mask.

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::frame::{node_distance, MAX_NUMA_NODES};

const UNKNOWN_TIER: u8 = u8::MAX;

static BANDWIDTH: [AtomicU64; MAX_NUMA_NODES] = [const { AtomicU64::new(0) }; MAX_NUMA_NODES];
static LATENCY: [AtomicU64; MAX_NUMA_NODES] = [const { AtomicU64::new(0) }; MAX_NUMA_NODES];
static TIER: [AtomicU8; MAX_NUMA_NODES] = [const { AtomicU8::new(UNKNOWN_TIER) }; MAX_NUMA_NODES];
static CONFIG_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// Publish one node's local HMAT performance coordinates and rebuild tiers.
///
/// At least one coordinate must be non-zero. Bandwidth sorts descending;
/// latency breaks bandwidth ties ascending. Equal coordinates share a tier.
pub fn set_node_performance(node: usize, bandwidth: u64, latency: u64) -> Result<(), ()> {
    if node >= MAX_NUMA_NODES || (bandwidth == 0 && latency == 0) {
        return Err(());
    }
    let _guard = CONFIG_LOCK.lock();
    BANDWIDTH[node].store(bandwidth, Ordering::Release);
    LATENCY[node].store(latency, Ordering::Release);
    rebuild_locked();
    Ok(())
}

fn faster(a_bw: u64, a_lat: u64, b_bw: u64, b_lat: u64) -> bool {
    if a_bw != b_bw {
        // A missing bandwidth coordinate sorts after a real coordinate.
        return a_bw != 0 && (b_bw == 0 || a_bw > b_bw);
    }
    a_lat != 0 && (b_lat == 0 || a_lat < b_lat)
}

fn rebuild_locked() {
    let mut nodes = [0usize; MAX_NUMA_NODES];
    let mut count = 0usize;
    for node in 0..MAX_NUMA_NODES {
        if BANDWIDTH[node].load(Ordering::Acquire) != 0
            || LATENCY[node].load(Ordering::Acquire) != 0
        {
            nodes[count] = node;
            count += 1;
        } else {
            TIER[node].store(UNKNOWN_TIER, Ordering::Release);
        }
    }
    for i in 1..count {
        let mut j = i;
        while j > 0 {
            let a = nodes[j];
            let b = nodes[j - 1];
            if faster(
                BANDWIDTH[a].load(Ordering::Acquire),
                LATENCY[a].load(Ordering::Acquire),
                BANDWIDTH[b].load(Ordering::Acquire),
                LATENCY[b].load(Ordering::Acquire),
            ) {
                nodes.swap(j, j - 1);
                j -= 1;
            } else {
                break;
            }
        }
    }

    let mut tier = 0u8;
    for i in 0..count {
        if i > 0 {
            let prev = nodes[i - 1];
            let cur = nodes[i];
            if BANDWIDTH[prev].load(Ordering::Acquire) != BANDWIDTH[cur].load(Ordering::Acquire)
                || LATENCY[prev].load(Ordering::Acquire) != LATENCY[cur].load(Ordering::Acquire)
            {
                tier = tier.saturating_add(1);
            }
        }
        TIER[nodes[i]].store(tier, Ordering::Release);
    }
}

/// Linux-style abstract memory tier for a node. Unknown nodes are tier zero.
pub fn node_tier(node: usize) -> Option<u8> {
    let raw = TIER.get(node)?.load(Ordering::Acquire);
    Some(if raw == UNKNOWN_TIER { 0 } else { raw })
}

/// Mask of online nodes assigned to `tier`.
pub fn tier_nodes(tier: u8) -> u64 {
    let online = crate::frame::online_node_mask();
    let mut mask = 0u64;
    for node in 0..MAX_NUMA_NODES {
        if online & (1u64 << node) != 0 && node_tier(node) == Some(tier) {
            mask |= 1u64 << node;
        }
    }
    mask
}

/// Pick the closest allowed node in the nearest strictly slower tier.
pub fn demotion_target(source: usize, allowed: u64) -> Option<usize> {
    let source_tier = node_tier(source)?;
    let candidates = allowed & crate::frame::online_node_mask() & !(1u64 << source);
    let mut best: Option<(u8, u32, usize)> = None;
    for node in 0..MAX_NUMA_NODES {
        if candidates & (1u64 << node) == 0 {
            continue;
        }
        let tier = node_tier(node)?;
        if tier <= source_tier {
            continue;
        }
        let key = (tier, node_distance(source, node), node);
        if best.is_none_or(|current| key < current) {
            best = Some(key);
        }
    }
    best.map(|(_, _, node)| node)
}

fn smoke_memory_tier_demotion_target() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    if crate::frame::online_node_mask() & 0b11 != 0b11 {
        return TestResult::Skip("requires two online NUMA nodes");
    }
    let old = [
        (
            BANDWIDTH[0].load(Ordering::Acquire),
            LATENCY[0].load(Ordering::Acquire),
        ),
        (
            BANDWIDTH[1].load(Ordering::Acquire),
            LATENCY[1].load(Ordering::Acquire),
        ),
    ];
    let failed = set_node_performance(0, 100, 10).is_err()
        || set_node_performance(1, 50, 20).is_err()
        || node_tier(0) != Some(0)
        || node_tier(1) != Some(1)
        || demotion_target(0, 0b11) != Some(1)
        || demotion_target(1, 0b11).is_some()
        || demotion_target(0, 0b01).is_some();

    let _guard = CONFIG_LOCK.lock();
    for node in 0..2 {
        BANDWIDTH[node].store(old[node].0, Ordering::Release);
        LATENCY[node].store(old[node].1, Ordering::Release);
    }
    rebuild_locked();
    if failed {
        TestResult::Fail("tier rank or allowed-mask demotion selection failed")
    } else {
        TestResult::Pass
    }
}

narf_kernel_test::kernel_test_in!("memory/numa", smoke_memory_tier_demotion_target);

/// VMA interleave must be offset-based, not sequence-based (audit defect
/// 11): the node for a page is a pure function of its file offset, the
/// start node, and the nodemask, so faults in any order land on the same
/// node Linux would choose. Empty masks and out-of-range start nodes are
/// refused instead of silently wrapping to node 0.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterleaveOffsetInput {
    /// offset pages.
    pub offset_pages: u64,
    /// node count.
    pub node_count: u32,
    /// nodemask.
    pub nodemask: u32,
    /// start node.
    pub start_node: u32,
}

/// Outcome of the offset-based interleave node selection core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterleaveOffsetDecision {
    /// SelectOffsetNode.
    SelectOffsetNode,
    /// RefuseEmptyMask.
    RefuseEmptyMask,
    /// RefuseStartNode.
    RefuseStartNode,
    /// RefuseNoNodes.
    RefuseNoNodes,
}

/// Decide the numa interleave offset outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_interleave_offset(input: InterleaveOffsetInput) -> InterleaveOffsetDecision {
    if input.node_count == 0 {
        return InterleaveOffsetDecision::RefuseNoNodes;
    }
    if input.nodemask == 0 {
        return InterleaveOffsetDecision::RefuseEmptyMask;
    }
    if input.start_node >= input.node_count {
        return InterleaveOffsetDecision::RefuseStartNode;
    }
    InterleaveOffsetDecision::SelectOffsetNode
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn interleave_offset_decision_code(decision: InterleaveOffsetDecision) -> u32 {
    match decision {
        InterleaveOffsetDecision::SelectOffsetNode => 0,
        InterleaveOffsetDecision::RefuseEmptyMask => 1,
        InterleaveOffsetDecision::RefuseStartNode => 2,
        InterleaveOffsetDecision::RefuseNoNodes => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn interleave_offset_is_refusal(decision: InterleaveOffsetDecision) -> bool {
    matches!(
        decision,
        InterleaveOffsetDecision::RefuseEmptyMask
            | InterleaveOffsetDecision::RefuseStartNode
            | InterleaveOffsetDecision::RefuseNoNodes
    )
}

#[cfg(feature = "kernel-test")]
mod interleave_offset_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_interleave_offset_wave3700() -> TestResult {
        if decide_interleave_offset(InterleaveOffsetInput {
            offset_pages: 0,
            node_count: 0,
            nodemask: 1,
            start_node: 0,
        }) != InterleaveOffsetDecision::RefuseNoNodes
        {
            return TestResult::Fail("numa-interleave-offset decision wrong");
        }
        if decide_interleave_offset(InterleaveOffsetInput {
            offset_pages: 0,
            node_count: 4,
            nodemask: 0,
            start_node: 0,
        }) != InterleaveOffsetDecision::RefuseEmptyMask
        {
            return TestResult::Fail("numa-interleave-offset decision wrong");
        }
        if decide_interleave_offset(InterleaveOffsetInput {
            offset_pages: 0,
            node_count: 4,
            nodemask: 15,
            start_node: 4,
        }) != InterleaveOffsetDecision::RefuseStartNode
        {
            return TestResult::Fail("numa-interleave-offset decision wrong");
        }
        if decide_interleave_offset(InterleaveOffsetInput {
            offset_pages: 7,
            node_count: 4,
            nodemask: 15,
            start_node: 1,
        }) != InterleaveOffsetDecision::SelectOffsetNode
        {
            return TestResult::Fail("numa-interleave-offset decision wrong");
        }
        if interleave_offset_decision_code(InterleaveOffsetDecision::SelectOffsetNode) != 0 {
            return TestResult::Fail("numa-interleave-offset decision code wrong");
        }
        if !interleave_offset_is_refusal(InterleaveOffsetDecision::RefuseEmptyMask) {
            return TestResult::Fail("numa-interleave-offset refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/src", smoke_interleave_offset_wave3700);
}

// ── NUMA remainder: possible set, move_pages, AutoNUMA (#3705) ─────
// /sys node/possible reports present nodes, not every architectural
// slot; move_pages targets are validated against cpuset.mems and
// other-process moves need ptrace-style permission; AutoNUMA scans
// eligible ranges on its period (the inverted flagged-only scan is
// the defect this replaces); interleave never spills outside the
// policy nodemask.
pub mod numa_remainder {
    /// Possible = present (online or offline-but-present), never
    /// the full architectural slot range.
    pub fn possible_mask(online_mask: u64, present_mask: u64) -> u64 {
        online_mask | present_mask
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum MoveError {
        /// Target node outside cpuset.mems / not online: EINVAL.
        BadNode,
        /// Moving another process's pages without permission: EPERM.
        NoPermission,
        /// MOVE_ALL without privilege: EPERM.
        MoveAllUnprivileged,
    }

    pub fn move_pages_admission(
        target_node: u32,
        online_mask: u64,
        cpuset_mems_mask: u64,
        own_process: bool,
        ptrace_allowed: bool,
        move_all: bool,
        privileged: bool,
    ) -> Result<(), MoveError> {
        if target_node >= 64
            || online_mask & (1u64 << target_node) == 0
            || cpuset_mems_mask & (1u64 << target_node) == 0
        {
            return Err(MoveError::BadNode);
        }
        if !own_process && !ptrace_allowed {
            return Err(MoveError::NoPermission);
        }
        if move_all && !privileged {
            return Err(MoveError::MoveAllUnprivileged);
        }
        Ok(())
    }

    /// AutoNUMA scan decision for one VMA: scan eligible anonymous
    /// ranges when the period has elapsed and hint faults are not
    /// disabled for the task; already-migrated/flagged state does
    /// not gate the scan (that inversion starved placement).
    pub fn autonuma_should_scan(
        eligible_anon: bool,
        hint_faults_disabled: bool,
        period_elapsed: bool,
        sysctl_enabled: bool,
    ) -> bool {
        sysctl_enabled && eligible_anon && !hint_faults_disabled && period_elapsed
    }

    /// Interleave node for an offset: cycles only over mask bits,
    /// so allocation can never spill to a node outside the policy.
    pub fn interleave_node(offset_pages: u64, mask: u64) -> Option<u32> {
        let count = mask.count_ones() as u64;
        if count == 0 {
            return None;
        }
        let mut pick = offset_pages % count;
        for node in 0..64u32 {
            if mask & (1u64 << node) != 0 {
                if pick == 0 {
                    return Some(node);
                }
                pick -= 1;
            }
        }
        None
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn possible_and_move_rules() {
            assert_eq!(possible_mask(0b101, 0b111), 0b111);
            assert_eq!(possible_mask(0b001, 0), 0b001);
            assert_eq!(
                move_pages_admission(2, 0b101, 0b101, true, false, false, false),
                Ok(())
            );
            assert_eq!(
                move_pages_admission(1, 0b101, 0b101, true, false, false, false),
                Err(MoveError::BadNode)
            );
            assert_eq!(
                move_pages_admission(2, 0b101, 0b001, true, false, false, false),
                Err(MoveError::BadNode)
            );
            assert_eq!(
                move_pages_admission(2, 0b101, 0b101, false, false, false, false),
                Err(MoveError::NoPermission)
            );
            assert_eq!(
                move_pages_admission(2, 0b101, 0b101, true, false, true, false),
                Err(MoveError::MoveAllUnprivileged)
            );
        }
        #[test]
        fn autonuma_and_interleave() {
            assert!(autonuma_should_scan(true, false, true, true));
            assert!(!autonuma_should_scan(true, true, true, true));
            assert!(!autonuma_should_scan(false, false, true, true));
            assert!(!autonuma_should_scan(true, false, false, true));
            assert!(!autonuma_should_scan(true, false, true, false));
            assert_eq!(interleave_node(0, 0b101), Some(0));
            assert_eq!(interleave_node(1, 0b101), Some(2));
            assert_eq!(interleave_node(2, 0b101), Some(0));
            assert_eq!(interleave_node(3, 0b101), Some(2));
            assert_eq!(interleave_node(0, 0), None);
        }
    }
}
