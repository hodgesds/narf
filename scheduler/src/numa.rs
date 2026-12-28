// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-task NUMA-node constraints.
//!
//! The scheduler owns task identity, so it also owns the small policy seam
//! used by cgroup-v2 `cpuset.mems`. The filesystem controller publishes an
//! effective node mask here; the userspace page-fault bridge reads it when
//! resolving `set_mempolicy` / `mbind`.

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::SharedRegistryLock;

/// No cgroup constraint: all node bits accepted by the memory layer.
pub const ALL_NUMA_NODES: u64 = u64::MAX;

const NEW_MEMS_SHARD: SharedRegistryLock<Option<BTreeMap<u64, u64>>> =
    SharedRegistryLock::new(None);
static TASK_MEMS_ALLOWED: [SharedRegistryLock<Option<BTreeMap<u64, u64>>>;
    narf_lib::percpu::MAX_CPUS] = [NEW_MEMS_SHARD; narf_lib::percpu::MAX_CPUS];
/// Monotonic fast-path gate. A false value proves no restrictive task mask has
/// ever been published, so the default lookup cannot find anything but
/// [`ALL_NUMA_NODES`] and need not disable IRQs or enter a shard.
static TASK_MEMS_RESTRICTION_POSSIBLE: AtomicBool = AtomicBool::new(false);

#[inline]
fn shard(task: u64) -> usize {
    task as usize % narf_lib::percpu::MAX_CPUS
}

/// Set the hard NUMA-node mask for `task`.
///
/// An empty mask means unconstrained/inherit and is normalized to all nodes.
pub fn set_task_mems_allowed(task: u64, mask: u64) {
    let allowed = if mask == 0 { ALL_NUMA_NODES } else { mask };
    if allowed != ALL_NUMA_NODES {
        // Publish possibility before the table mutation. A racing reader may
        // conservatively take the lock before insertion completes, but can
        // never skip a completed restrictive publication.
        TASK_MEMS_RESTRICTION_POSSIBLE.store(true, Ordering::Release);
    }
    TASK_MEMS_ALLOWED[shard(task)]
        .lock()
        .get_or_insert_with(BTreeMap::new)
        .insert(task, allowed);
}

/// Return the hard NUMA-node mask for `task`.
pub fn task_mems_allowed(task: u64) -> u64 {
    if !TASK_MEMS_RESTRICTION_POSSIBLE.load(Ordering::Acquire) {
        return ALL_NUMA_NODES;
    }
    TASK_MEMS_ALLOWED[shard(task)]
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).copied())
        .unwrap_or(ALL_NUMA_NODES)
}

/// Remove a task's stored NUMA constraint at detach/exit.
pub fn clear_task_mems_allowed(task: u64) {
    if let Some(m) = TASK_MEMS_ALLOWED[shard(task)].lock().as_mut() {
        m.remove(&task);
    }
}

/// Periodic-balancer placement core for the NUMA audit remainder: a task
/// only migrates when its home node is below the free-memory threshold, the
/// target node has headroom, and the SLIT distance is not more than twice
/// the local distance. Pinned tasks never move. This is the decision the
/// EEVDF balancer consumes; it does not itself migrate anything.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumaPlacementInput {
    /// local distance.
    pub local_distance: u32,
    /// remote distance.
    pub remote_distance: u32,
    /// local free pct.
    pub local_free_pct: u32,
    /// remote free pct.
    pub remote_free_pct: u32,
    /// threshold pct.
    pub threshold_pct: u32,
    /// pinned local.
    pub pinned_local: bool,
}

/// Outcome of the distance-and-headroom placement decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumaPlacementDecision {
    /// StayLocal.
    StayLocal,
    /// MigrateRemote.
    MigrateRemote,
    /// DeferNoHeadroom.
    DeferNoHeadroom,
    /// DeferDistance.
    DeferDistance,
}

/// Decide the numa placement outcome. Rules are ordered: the first matching
/// guard wins, so refusal and deferral states take precedence over the
/// admitting outcome.
#[allow(dead_code)]
pub fn decide_numa_placement(input: NumaPlacementInput) -> NumaPlacementDecision {
    if input.pinned_local {
        return NumaPlacementDecision::StayLocal;
    }
    if input.local_free_pct >= input.threshold_pct {
        return NumaPlacementDecision::StayLocal;
    }
    if input.remote_free_pct < input.threshold_pct {
        return NumaPlacementDecision::DeferNoHeadroom;
    }
    if input.remote_distance > input.local_distance.saturating_mul(2) {
        return NumaPlacementDecision::DeferDistance;
    }
    NumaPlacementDecision::MigrateRemote
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn numa_placement_decision_code(decision: NumaPlacementDecision) -> u32 {
    match decision {
        NumaPlacementDecision::StayLocal => 0,
        NumaPlacementDecision::MigrateRemote => 1,
        NumaPlacementDecision::DeferNoHeadroom => 2,
        NumaPlacementDecision::DeferDistance => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn numa_placement_is_refusal(decision: NumaPlacementDecision) -> bool {
    let _ = decision;
    false
}

#[cfg(test)]
mod numa_placement_wave3700_tests {
    use super::*;

    #[test]
    fn numa_placement_decision_table() {
        assert_eq!(
            decide_numa_placement(NumaPlacementInput {
                local_distance: 10,
                remote_distance: 20,
                local_free_pct: 5,
                remote_free_pct: 50,
                threshold_pct: 20,
                pinned_local: true
            }),
            NumaPlacementDecision::StayLocal
        );
        assert_eq!(
            decide_numa_placement(NumaPlacementInput {
                local_distance: 10,
                remote_distance: 20,
                local_free_pct: 50,
                remote_free_pct: 50,
                threshold_pct: 20,
                pinned_local: false
            }),
            NumaPlacementDecision::StayLocal
        );
        assert_eq!(
            decide_numa_placement(NumaPlacementInput {
                local_distance: 10,
                remote_distance: 20,
                local_free_pct: 5,
                remote_free_pct: 10,
                threshold_pct: 20,
                pinned_local: false
            }),
            NumaPlacementDecision::DeferNoHeadroom
        );
        assert_eq!(
            decide_numa_placement(NumaPlacementInput {
                local_distance: 10,
                remote_distance: 30,
                local_free_pct: 5,
                remote_free_pct: 50,
                threshold_pct: 20,
                pinned_local: false
            }),
            NumaPlacementDecision::DeferDistance
        );
        assert_eq!(
            decide_numa_placement(NumaPlacementInput {
                local_distance: 10,
                remote_distance: 20,
                local_free_pct: 5,
                remote_free_pct: 50,
                threshold_pct: 20,
                pinned_local: false
            }),
            NumaPlacementDecision::MigrateRemote
        );
        assert_eq!(
            numa_placement_decision_code(NumaPlacementDecision::StayLocal),
            0
        );
    }
}
