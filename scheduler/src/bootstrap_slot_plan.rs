// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bootstrap capability slot plan validation (Refs #2543).
//!
//! The dispatch gate resolves every presented capability against the
//! calling task's `CapTable`, but no production path populates the
//! bootstrap slots `0..16` yet: tables are created empty and every
//! presented cap resolves `Revoked`. Before an installer can run at
//! task creation, the enumerated bootstrap set itself needs a
//! checked shape: which slot holds which kind, with which rights,
//! and what a plan must never contain (gaps inside the reserved
//! range, duplicate slots, write rights on read-only kinds, or a
//! plan that silently omits the ring pair the Bootstrap syscall
//! hands out).
//!
//! This module is that checked shape. It is deliberately pure: it
//! validates a proposed plan and renders the install order, but it
//! does not touch `CapTable` or `CallerAuthority`. The installer
//! slice consumes [`BootstrapPlan::install_order`] and calls the
//! existing `install_bootstrap` path per entry; deciding the final
//! production set (the open question in #2543) stays with that
//! slice and its reviewer, while every candidate set can already
//! be proven well-formed here.

/// First reserved bootstrap slot.
pub const BOOTSTRAP_SLOT_FIRST: u16 = 0;
/// One past the last reserved bootstrap slot (`0..16`).
pub const BOOTSTRAP_SLOT_END: u16 = 16;
/// Maximum entries a bootstrap plan may carry.
pub const BOOTSTRAP_PLAN_MAX: usize = 16;

/// Capability kinds that may appear in a bootstrap plan.
///
/// Mirrors the kinds named in #2543 (Ring/Endpoint/Task) plus the
/// two kinds a new task needs before its first syscall can be
/// serviced: a memory cap for its initial mapping and a clock cap
/// for monotonic reads. Anything else must arrive by later
/// transfer, never by bootstrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BootstrapKind {
    /// Submission ring handed out by the Bootstrap syscall.
    SubmissionRing,
    /// Completion ring handed out by the Bootstrap syscall.
    CompletionRing,
    /// Endpoint for IPC with the parent / init.
    Endpoint,
    /// The task's own task capability.
    Task,
    /// Initial memory mapping capability.
    Memory,
    /// Monotonic clock read capability.
    Clock,
}

impl BootstrapKind {
    /// Whether this kind is one of the Bootstrap-syscall ring pair.
    pub const fn is_ring(self) -> bool {
        matches!(self, Self::SubmissionRing | Self::CompletionRing)
    }

    /// Whether two entries of this kind may coexist in one plan.
    ///
    /// Rings, task, memory and clock are singletons; a task may be
    /// bootstrapped with several endpoints (parent, logger, ...).
    pub const fn allows_multiple(self) -> bool {
        matches!(self, Self::Endpoint)
    }

    /// Rights ceiling for this kind: a plan may narrow, never widen.
    pub const fn max_rights(self) -> BootstrapRights {
        match self {
            Self::SubmissionRing => BootstrapRights::READ_WRITE,
            Self::CompletionRing => BootstrapRights::READ_WRITE,
            Self::Endpoint => BootstrapRights::READ_WRITE,
            Self::Task => BootstrapRights::READ,
            Self::Memory => BootstrapRights::READ_WRITE,
            Self::Clock => BootstrapRights::READ,
        }
    }
}

/// Rights a bootstrap entry may carry, as a small bit set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BootstrapRights(pub u8);

impl BootstrapRights {
    /// No rights; never valid in a plan.
    pub const NONE: Self = Self(0);
    /// Read / receive.
    pub const READ: Self = Self(1 << 0);
    /// Write / send.
    pub const WRITE: Self = Self(1 << 1);
    /// Read and write.
    pub const READ_WRITE: Self = Self(0b11);
    /// Derive a narrower cap from this one.
    pub const DERIVE: Self = Self(1 << 2);

    /// Whether `self` is a subset of `ceiling`.
    pub const fn within(self, ceiling: Self) -> bool {
        self.0 & !ceiling.0 == 0
    }

    /// Whether any right bit is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// One planned bootstrap installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapEntry {
    /// Slot in `0..16` the cap is installed into.
    pub slot: u16,
    /// Kind of capability installed.
    pub kind: BootstrapKind,
    /// Rights granted; must be non-empty and within the kind ceiling.
    pub rights: BootstrapRights,
}

/// Why a bootstrap plan was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapPlanError {
    /// The plan has no entries; a task with an empty table is the
    /// exact defect #2543 reports, so it is never a valid plan.
    Empty,
    /// More entries than reserved slots.
    TooManyEntries,
    /// An entry targets a slot outside `0..16`.
    SlotOutOfRange {
        /// The offending slot.
        slot: u16,
    },
    /// Two entries target the same slot.
    DuplicateSlot {
        /// The duplicated slot.
        slot: u16,
    },
    /// A singleton kind appears more than once.
    DuplicateKind {
        /// The duplicated kind.
        kind: BootstrapKind,
    },
    /// An entry carries no rights.
    EmptyRights {
        /// Slot of the entry with empty rights.
        slot: u16,
    },
    /// Rights exceed the kind's ceiling (including `DERIVE`, which
    /// bootstrap caps never carry: derivation is a transfer-time
    /// decision, not a birthright).
    RightsTooWide {
        /// Slot of the entry with excessive rights.
        slot: u16,
    },
    /// The submission/completion ring pair is incomplete. The
    /// Bootstrap syscall hands out both ids; a plan installing
    /// only one would leave the other id unresolvable.
    IncompleteRingPair,
    /// No task cap: a task that cannot name itself cannot be
    /// signalled, waited on, or revoked by slot.
    MissingTaskCap,
}

/// A validated bootstrap plan, entries sorted by slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapPlan {
    entries: [Option<BootstrapEntry>; BOOTSTRAP_PLAN_MAX],
    len: usize,
}

impl BootstrapPlan {
    /// Validate `entries` and build the plan in slot order.
    pub fn validate(entries: &[BootstrapEntry]) -> Result<Self, BootstrapPlanError> {
        if entries.is_empty() {
            return Err(BootstrapPlanError::Empty);
        }
        if entries.len() > BOOTSTRAP_PLAN_MAX {
            return Err(BootstrapPlanError::TooManyEntries);
        }
        let mut seen_slots = 0u32;
        let mut seen_kinds = [false; 6];
        let mut has_sq = false;
        let mut has_cq = false;
        let mut has_task = false;
        for entry in entries {
            if entry.slot >= BOOTSTRAP_SLOT_END {
                return Err(BootstrapPlanError::SlotOutOfRange { slot: entry.slot });
            }
            let bit = 1u32 << entry.slot;
            if seen_slots & bit != 0 {
                return Err(BootstrapPlanError::DuplicateSlot { slot: entry.slot });
            }
            seen_slots |= bit;
            if entry.rights.is_empty() {
                return Err(BootstrapPlanError::EmptyRights { slot: entry.slot });
            }
            if !entry.rights.within(entry.kind.max_rights()) {
                return Err(BootstrapPlanError::RightsTooWide { slot: entry.slot });
            }
            let idx = entry.kind as usize;
            if seen_kinds[idx] && !entry.kind.allows_multiple() {
                return Err(BootstrapPlanError::DuplicateKind { kind: entry.kind });
            }
            seen_kinds[idx] = true;
            match entry.kind {
                BootstrapKind::SubmissionRing => has_sq = true,
                BootstrapKind::CompletionRing => has_cq = true,
                BootstrapKind::Task => has_task = true,
                _ => {}
            }
        }
        if has_sq != has_cq {
            return Err(BootstrapPlanError::IncompleteRingPair);
        }
        if !has_task {
            return Err(BootstrapPlanError::MissingTaskCap);
        }
        let mut sorted: [Option<BootstrapEntry>; BOOTSTRAP_PLAN_MAX] = [None; BOOTSTRAP_PLAN_MAX];
        let mut len = 0usize;
        // Insertion sort by slot; at most 16 entries, at task
        // creation, so clarity beats asymptotics.
        for entry in entries {
            let mut i = len;
            while i > 0 {
                match sorted[i - 1] {
                    Some(prev) if prev.slot > entry.slot => {
                        sorted[i] = Some(prev);
                        i -= 1;
                    }
                    _ => break,
                }
            }
            sorted[i] = Some(*entry);
            len += 1;
        }
        Ok(Self {
            entries: sorted,
            len,
        })
    }

    /// Number of entries in the plan.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the plan has no entries (unreachable after
    /// validation; kept for API symmetry).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Entries in install order (ascending slot). The installer
    /// walks this and calls `install_bootstrap` per entry; a
    /// failure mid-walk must roll back the prefix, which is why
    /// the order is deterministic and slot-ascending.
    pub fn install_order(&self) -> impl Iterator<Item = BootstrapEntry> + '_ {
        self.entries[..self.len].iter().filter_map(|e| *e)
    }

    /// The entry planned for `slot`, if any.
    pub fn entry_at(&self, slot: u16) -> Option<BootstrapEntry> {
        self.install_order().find(|e| e.slot == slot)
    }

    /// Whether every reserved slot `0..16` is populated. Not
    /// required — gaps are legal so later transfers have somewhere
    /// to land — but the census accessor from the prior slice can
    /// report it.
    pub const fn is_dense(&self) -> bool {
        self.len == BOOTSTRAP_PLAN_MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(slot: u16, kind: BootstrapKind, rights: BootstrapRights) -> BootstrapEntry {
        BootstrapEntry { slot, kind, rights }
    }

    fn minimal() -> [BootstrapEntry; 3] {
        [
            entry(
                0,
                BootstrapKind::SubmissionRing,
                BootstrapRights::READ_WRITE,
            ),
            entry(
                1,
                BootstrapKind::CompletionRing,
                BootstrapRights::READ_WRITE,
            ),
            entry(2, BootstrapKind::Task, BootstrapRights::READ),
        ]
    }

    #[test]
    fn minimal_plan_validates_and_sorts() {
        let mut entries = minimal();
        entries.reverse();
        let plan = BootstrapPlan::validate(&entries).unwrap();
        let slots: [u16; 3] = plan
            .install_order()
            .map(|e| e.slot)
            .collect::<alloc::vec::Vec<_>>()
            .try_into()
            .unwrap();
        assert_eq!(slots, [0, 1, 2]);
        assert_eq!(plan.len(), 3);
        assert!(!plan.is_dense());
    }

    #[test]
    fn empty_plan_is_the_reported_defect() {
        assert_eq!(BootstrapPlan::validate(&[]), Err(BootstrapPlanError::Empty));
    }

    #[test]
    fn slot_outside_reserved_range_rejected() {
        let mut entries = minimal();
        entries[2].slot = 16;
        assert_eq!(
            BootstrapPlan::validate(&entries),
            Err(BootstrapPlanError::SlotOutOfRange { slot: 16 })
        );
    }

    #[test]
    fn duplicate_slot_rejected() {
        let mut entries = minimal();
        entries[2].slot = 1;
        assert_eq!(
            BootstrapPlan::validate(&entries),
            Err(BootstrapPlanError::DuplicateSlot { slot: 1 })
        );
    }

    #[test]
    fn duplicate_singleton_kind_rejected_but_endpoints_repeat() {
        let dup = [
            entry(0, BootstrapKind::Task, BootstrapRights::READ),
            entry(1, BootstrapKind::Task, BootstrapRights::READ),
        ];
        assert_eq!(
            BootstrapPlan::validate(&dup),
            Err(BootstrapPlanError::DuplicateKind {
                kind: BootstrapKind::Task
            })
        );
        let ok = [
            entry(0, BootstrapKind::Task, BootstrapRights::READ),
            entry(1, BootstrapKind::Endpoint, BootstrapRights::READ_WRITE),
            entry(2, BootstrapKind::Endpoint, BootstrapRights::READ),
        ];
        assert!(BootstrapPlan::validate(&ok).is_ok());
    }

    #[test]
    fn rights_ceiling_and_derive_enforced() {
        let wide = [entry(0, BootstrapKind::Task, BootstrapRights::READ_WRITE)];
        assert_eq!(
            BootstrapPlan::validate(&wide),
            Err(BootstrapPlanError::RightsTooWide { slot: 0 })
        );
        let derive = [entry(
            0,
            BootstrapKind::Endpoint,
            BootstrapRights(BootstrapRights::READ.0 | BootstrapRights::DERIVE.0),
        )];
        assert_eq!(
            BootstrapPlan::validate(&derive),
            Err(BootstrapPlanError::RightsTooWide { slot: 0 })
        );
        let empty = [entry(0, BootstrapKind::Task, BootstrapRights::NONE)];
        assert_eq!(
            BootstrapPlan::validate(&empty),
            Err(BootstrapPlanError::EmptyRights { slot: 0 })
        );
    }

    #[test]
    fn ring_pair_and_task_cap_required() {
        let half = [
            entry(
                0,
                BootstrapKind::SubmissionRing,
                BootstrapRights::READ_WRITE,
            ),
            entry(1, BootstrapKind::Task, BootstrapRights::READ),
        ];
        assert_eq!(
            BootstrapPlan::validate(&half),
            Err(BootstrapPlanError::IncompleteRingPair)
        );
        let no_task = [entry(0, BootstrapKind::Clock, BootstrapRights::READ)];
        assert_eq!(
            BootstrapPlan::validate(&no_task),
            Err(BootstrapPlanError::MissingTaskCap)
        );
    }

    #[test]
    fn entry_at_and_too_many() {
        let plan = BootstrapPlan::validate(&minimal()).unwrap();
        assert_eq!(
            plan.entry_at(1).unwrap().kind,
            BootstrapKind::CompletionRing
        );
        assert_eq!(plan.entry_at(9), None);
        let many = [entry(0, BootstrapKind::Endpoint, BootstrapRights::READ); 17];
        assert_eq!(
            BootstrapPlan::validate(&many),
            Err(BootstrapPlanError::TooManyEntries)
        );
    }
}
