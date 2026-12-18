// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bootstrap ring-id admission decision (Refs #2543).
//!
//! The Bootstrap syscall mints plain `u64` ring ids
//! (`NEXT_CAP_ID`) and writes them into the bootstrap header as
//! `sq_cap`/`cq_cap`; those ids are not entries in the calling
//! task's `CapTable`, so the dispatch gate cannot resolve them.
//! #2543 leaves the choice open: install the ids as real table
//! entries at bootstrap time, or keep them as plain ids beside
//! the table. Either way, the moment an id is presented back to
//! the kernel someone must decide whether it names *this* task's
//! ring, the sibling ring, another task's ring, or nothing at
//! all — and that decision must be fail-closed and must not leak
//! which of the failure cases occurred to an unprivileged caller.
//!
//! This module is that decision, pure and total. It models the
//! per-task ring-id record the syscall would keep (the two ids,
//! the generation they were minted in, and whether bootstrap has
//! already run) and classifies a presented id. The wiring slice
//! stores one [`BootstrapRingRecord`] per task and, on
//! [`RingAdmission::Admit`], resolves through the `CapTable`
//! entry installed for the matching slot; on any refusal it
//! returns the same `Revoked` the gate already returns for an
//! empty table, so probing cannot distinguish the cases.

/// Which ring of the pair an id names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RingSide {
    /// Submission queue (`sq_cap`).
    Submission,
    /// Completion queue (`cq_cap`).
    Completion,
}

impl RingSide {
    /// The opposite side of the pair.
    pub const fn other(self) -> Self {
        match self {
            Self::Submission => Self::Completion,
            Self::Completion => Self::Submission,
        }
    }

    /// Reserved bootstrap slot this side installs into. Matches
    /// the slot-plan convention: SQ at 0, CQ at 1.
    pub const fn bootstrap_slot(self) -> u16 {
        match self {
            Self::Submission => 0,
            Self::Completion => 1,
        }
    }
}

/// Per-task record of the ring ids minted by the Bootstrap
/// syscall. `None` ids mean bootstrap has not run (or has been
/// revoked); the generation fences ids minted before an exec or
/// a table reset, mirroring cap generations elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapRingRecord {
    sq_id: Option<u64>,
    cq_id: Option<u64>,
    generation: u32,
    bootstrapped: bool,
}

impl BootstrapRingRecord {
    /// A fresh task that has not run the Bootstrap syscall.
    pub const fn new() -> Self {
        Self {
            sq_id: None,
            cq_id: None,
            generation: 0,
            bootstrapped: false,
        }
    }

    /// Whether bootstrap has already minted ids for this task.
    /// A second Bootstrap syscall must not silently re-mint: the
    /// old ids may already be shared with a child or a daemon.
    pub const fn already_bootstrapped(&self) -> bool {
        self.bootstrapped
    }

    /// Current generation; presented ids from older generations
    /// are refused even if the numeric id collides.
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Mint the pair. Refuses when bootstrap already ran, when
    /// either id is the reserved zero id, or when both sides
    /// would share one id (the gate could not tell SQ from CQ).
    pub fn mint(&mut self, sq_id: u64, cq_id: u64) -> Result<(), MintError> {
        if self.bootstrapped {
            return Err(MintError::AlreadyBootstrapped);
        }
        if sq_id == 0 || cq_id == 0 {
            return Err(MintError::ZeroId);
        }
        if sq_id == cq_id {
            return Err(MintError::AliasedIds);
        }
        self.sq_id = Some(sq_id);
        self.cq_id = Some(cq_id);
        self.bootstrapped = true;
        Ok(())
    }

    /// Revoke both ids and advance the generation (exec, table
    /// reset, task teardown). After revocation every previously
    /// minted id is refused, and a fresh bootstrap may mint anew
    /// in the new generation.
    pub fn revoke(&mut self) {
        self.sq_id = None;
        self.cq_id = None;
        self.bootstrapped = false;
        self.generation = self.generation.wrapping_add(1);
    }

    /// The recorded id for `side`, if minted.
    pub const fn id_for(&self, side: RingSide) -> Option<u64> {
        match side {
            RingSide::Submission => self.sq_id,
            RingSide::Completion => self.cq_id,
        }
    }
}

impl Default for BootstrapRingRecord {
    fn default() -> Self {
        Self::new()
    }
}

/// Why minting a ring pair was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintError {
    /// Bootstrap already ran for this task in this generation.
    AlreadyBootstrapped,
    /// Zero is the reserved null id and is never minted.
    ZeroId,
    /// SQ and CQ ids must differ.
    AliasedIds,
}

/// Classification of a presented ring id. Only `Admit` may
/// proceed to table resolution; every other variant collapses
/// to the gate's existing `Revoked` answer at the syscall edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingAdmission {
    /// The id names this task's ring on the expected side.
    Admit {
        /// Side the id actually names.
        side: RingSide,
        /// Bootstrap slot to resolve through the `CapTable`.
        slot: u16,
    },
    /// The id names this task's *other* ring: a confused-deputy
    /// shape (CQ id presented where SQ was required). Refused,
    /// but logged distinctly kernel-side.
    WrongSide {
        /// Side the id actually names.
        actual: RingSide,
    },
    /// Bootstrap never ran, or the ids were revoked.
    NotBootstrapped,
    /// The id is not this task's in the current generation:
    /// foreign, stale, zero, or fabricated — indistinguishable
    /// by design.
    Unknown,
}

/// Decide whether `presented` may act as `expected` for the task
/// owning `record`, in generation `presented_generation`.
///
/// The generation check runs before the id comparison so a stale
/// id that happens to collide with a freshly minted one is still
/// refused; the zero id is refused before any comparison so a
/// record with no ids can never "match" a presented zero.
pub fn admit_ring_id(
    record: &BootstrapRingRecord,
    expected: RingSide,
    presented: u64,
    presented_generation: u32,
) -> RingAdmission {
    if presented == 0 {
        return RingAdmission::Unknown;
    }
    if !record.already_bootstrapped() {
        return RingAdmission::NotBootstrapped;
    }
    if presented_generation != record.generation() {
        return RingAdmission::Unknown;
    }
    if record.id_for(expected) == Some(presented) {
        return RingAdmission::Admit {
            side: expected,
            slot: expected.bootstrap_slot(),
        };
    }
    if record.id_for(expected.other()) == Some(presented) {
        return RingAdmission::WrongSide {
            actual: expected.other(),
        };
    }
    RingAdmission::Unknown
}

/// Whether an admission outcome may proceed to `CapTable`
/// resolution. Centralised so no caller open-codes the match
/// and accidentally admits `WrongSide`.
pub const fn may_resolve(admission: RingAdmission) -> bool {
    matches!(admission, RingAdmission::Admit { .. })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minted() -> BootstrapRingRecord {
        let mut record = BootstrapRingRecord::new();
        record.mint(41, 42).unwrap();
        record
    }

    #[test]
    fn fresh_record_refuses_everything() {
        let record = BootstrapRingRecord::new();
        assert_eq!(
            admit_ring_id(&record, RingSide::Submission, 41, 0),
            RingAdmission::NotBootstrapped
        );
        assert!(!may_resolve(RingAdmission::NotBootstrapped));
    }

    #[test]
    fn mint_then_admit_both_sides() {
        let record = minted();
        assert_eq!(
            admit_ring_id(&record, RingSide::Submission, 41, 0),
            RingAdmission::Admit {
                side: RingSide::Submission,
                slot: 0
            }
        );
        assert_eq!(
            admit_ring_id(&record, RingSide::Completion, 42, 0),
            RingAdmission::Admit {
                side: RingSide::Completion,
                slot: 1
            }
        );
        assert!(may_resolve(RingAdmission::Admit {
            side: RingSide::Submission,
            slot: 0
        }));
    }

    #[test]
    fn wrong_side_is_distinct_but_refused() {
        let record = minted();
        let outcome = admit_ring_id(&record, RingSide::Submission, 42, 0);
        assert_eq!(
            outcome,
            RingAdmission::WrongSide {
                actual: RingSide::Completion
            }
        );
        assert!(!may_resolve(outcome));
    }

    #[test]
    fn foreign_and_zero_ids_are_unknown() {
        let record = minted();
        assert_eq!(
            admit_ring_id(&record, RingSide::Submission, 7, 0),
            RingAdmission::Unknown
        );
        assert_eq!(
            admit_ring_id(&record, RingSide::Submission, 0, 0),
            RingAdmission::Unknown
        );
    }

    #[test]
    fn double_mint_zero_and_alias_refused() {
        let mut record = minted();
        assert_eq!(record.mint(1, 2), Err(MintError::AlreadyBootstrapped));
        let mut fresh = BootstrapRingRecord::new();
        assert_eq!(fresh.mint(0, 2), Err(MintError::ZeroId));
        assert_eq!(fresh.mint(3, 3), Err(MintError::AliasedIds));
        assert!(!fresh.already_bootstrapped());
    }

    #[test]
    fn revoke_fences_old_generation_even_on_id_collision() {
        let mut record = minted();
        record.revoke();
        assert_eq!(record.generation(), 1);
        assert_eq!(
            admit_ring_id(&record, RingSide::Submission, 41, 0),
            RingAdmission::NotBootstrapped
        );
        // Re-mint the very same numeric ids in the new generation:
        // the stale presentation must still be refused.
        record.mint(41, 42).unwrap();
        assert_eq!(
            admit_ring_id(&record, RingSide::Submission, 41, 0),
            RingAdmission::Unknown
        );
        assert!(matches!(
            admit_ring_id(&record, RingSide::Submission, 41, 1),
            RingAdmission::Admit { .. }
        ));
    }

    #[test]
    fn side_helpers() {
        assert_eq!(RingSide::Submission.other(), RingSide::Completion);
        assert_eq!(RingSide::Completion.other(), RingSide::Submission);
        assert_eq!(RingSide::Submission.bootstrap_slot(), 0);
        assert_eq!(RingSide::Completion.bootstrap_slot(), 1);
        let record = minted();
        assert_eq!(record.id_for(RingSide::Submission), Some(41));
        assert_eq!(BootstrapRingRecord::default(), BootstrapRingRecord::new());
    }
}
