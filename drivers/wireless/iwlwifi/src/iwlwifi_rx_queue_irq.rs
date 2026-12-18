// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! iwlwifi RX queue-to-IRQ-vector assignment (Refs #2998).
//!
//! All RX queues route to a single host IRQ vector, so one CPU
//! takes every receive interrupt and the multi-queue hardware
//! buys nothing. The per-queue servicing readiness gate
//! landed; the assignment itself remains: which queue lands on
//! which vector/CPU, respecting the vectors MSI-X actually
//! granted, keeping the default/control queue on the boot CPU,
//! and spreading data queues without ever assigning two queues
//! to a vector the platform did not grant. Linux iwlwifi maps
//! RX queues to MSI-X vectors with affinity hints per queue.
//!
//! This module is the assignment plan, pure: queue facts +
//! granted vectors + CPU count in, per-queue vector/CPU out.
//! The MSI-X wiring slice programs it; the spreading rules
//! live here.

/// Maximum RX queues planned.
pub const MAX_RX_QUEUES: usize = 16;

/// Role of an RX queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RxQueueRole {
    /// Default/control queue (management, unmatched traffic).
    Default,
    /// Data queue for a TID/AC class.
    Data,
    /// Monitor capture queue.
    Monitor,
}

/// Facts about one RX queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxQueueFacts {
    /// Queue index in hardware.
    pub index: u8,
    /// Queue role.
    pub role: RxQueueRole,
    /// Queue enabled in the current configuration.
    pub enabled: bool,
}

/// Assignment for one queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueAssignment {
    /// Queue index.
    pub queue: u8,
    /// MSI-X vector index assigned.
    pub vector: u16,
    /// CPU the vector's affinity targets.
    pub cpu: u32,
}

/// A complete assignment plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqAssignmentPlan {
    assignments: [Option<QueueAssignment>; MAX_RX_QUEUES],
    len: usize,
    /// Vectors actually used (<= granted).
    pub vectors_used: u16,
}

impl IrqAssignmentPlan {
    /// Assignments in queue order.
    pub fn assignments(&self) -> impl Iterator<Item = QueueAssignment> + '_ {
        self.assignments[..self.len].iter().filter_map(|a| *a)
    }

    /// Number of queues assigned.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no queues assigned.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Assignment for one queue index, when assigned.
    pub fn for_queue(&self, queue: u8) -> Option<QueueAssignment> {
        self.assignments().find(|a| a.queue == queue)
    }
}

/// Plan queue-to-vector assignment.
///
/// Rules:
/// - disabled queues get no vector;
/// - the default/control queue always lands on vector 0 /
///   CPU 0 (management latency must not depend on spreading);
/// - data queues spread round-robin over the remaining
///   granted vectors, wrapping when queues outnumber vectors
///   (sharing is legal; inventing vectors is not);
/// - with a single granted vector everything shares vector 0
///   — the current behaviour, now explicit;
/// - CPU affinity follows the vector: vector v targets CPU
///   `v % cpu_count`, so affinity spreads with vectors.
pub fn plan_rx_irq_assignment(
    queues: &[RxQueueFacts],
    granted_vectors: u16,
    cpu_count: u32,
) -> IrqAssignmentPlan {
    let vectors = granted_vectors.max(1);
    let cpus = cpu_count.max(1);
    let mut plan = IrqAssignmentPlan {
        assignments: [None; MAX_RX_QUEUES],
        len: 0,
        vectors_used: 0,
    };
    let mut next_data_vector: u16 = if vectors > 1 { 1 } else { 0 };
    for queue in queues {
        if !queue.enabled || plan.len >= MAX_RX_QUEUES {
            continue;
        }
        let vector = match queue.role {
            RxQueueRole::Default => 0,
            RxQueueRole::Data | RxQueueRole::Monitor => {
                let assigned = next_data_vector;
                next_data_vector += 1;
                if next_data_vector >= vectors {
                    next_data_vector = if vectors > 1 { 1 } else { 0 };
                }
                assigned
            }
        };
        plan.assignments[plan.len] = Some(QueueAssignment {
            queue: queue.index,
            vector,
            cpu: (vector as u32) % cpus,
        });
        plan.len += 1;
        if vector + 1 > plan.vectors_used {
            plan.vectors_used = vector + 1;
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queues() -> [RxQueueFacts; 5] {
        [
            RxQueueFacts {
                index: 0,
                role: RxQueueRole::Default,
                enabled: true,
            },
            RxQueueFacts {
                index: 1,
                role: RxQueueRole::Data,
                enabled: true,
            },
            RxQueueFacts {
                index: 2,
                role: RxQueueRole::Data,
                enabled: true,
            },
            RxQueueFacts {
                index: 3,
                role: RxQueueRole::Data,
                enabled: true,
            },
            RxQueueFacts {
                index: 4,
                role: RxQueueRole::Monitor,
                enabled: false,
            },
        ]
    }

    #[test]
    fn data_queues_spread_default_stays_home() {
        let plan = plan_rx_irq_assignment(&queues(), 4, 8);
        assert_eq!(plan.len(), 4);
        assert_eq!(plan.for_queue(0).unwrap().vector, 0);
        assert_eq!(plan.for_queue(0).unwrap().cpu, 0);
        assert_eq!(plan.for_queue(1).unwrap().vector, 1);
        assert_eq!(plan.for_queue(2).unwrap().vector, 2);
        assert_eq!(plan.for_queue(3).unwrap().vector, 3);
        assert_eq!(plan.for_queue(4), None);
        assert_eq!(plan.vectors_used, 4);
        assert!(!plan.is_empty());
    }

    #[test]
    fn queues_wrap_when_outnumbering_vectors() {
        let plan = plan_rx_irq_assignment(&queues(), 2, 4);
        // Data queues share vector 1.
        assert_eq!(plan.for_queue(1).unwrap().vector, 1);
        assert_eq!(plan.for_queue(2).unwrap().vector, 1);
        assert_eq!(plan.for_queue(3).unwrap().vector, 1);
        assert_eq!(plan.vectors_used, 2);
    }

    #[test]
    fn single_vector_is_explicit_current_behaviour() {
        let plan = plan_rx_irq_assignment(&queues(), 1, 8);
        assert!(plan.assignments().all(|a| a.vector == 0 && a.cpu == 0));
        assert_eq!(plan.vectors_used, 1);
    }

    #[test]
    fn cpu_affinity_wraps_with_cpu_count() {
        let plan = plan_rx_irq_assignment(&queues(), 4, 2);
        assert_eq!(plan.for_queue(2).unwrap().cpu, 0);
        assert_eq!(plan.for_queue(3).unwrap().cpu, 1);
    }

    #[test]
    fn degenerate_inputs_do_not_panic() {
        let plan = plan_rx_irq_assignment(&[], 0, 0);
        assert!(plan.is_empty());
        let plan = plan_rx_irq_assignment(&queues(), 0, 0);
        assert_eq!(plan.vectors_used, 1);
    }
}
