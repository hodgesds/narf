// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID multitouch frame commit ordering (Refs #2808).
//!
//! Even with a frame-sync boundary decision, the evdev commit
//! itself has ordering rules: slot selection precedes the
//! slot's axes, tracking-id release is `-1` and comes with no
//! further axes for that slot, BTN_TOOL/BTN_TOUCH aggregates
//! commit after the slots they summarise, and SYN_REPORT ends
//! the frame exactly once. Getting any of these wrong produces
//! the classic userspace symptoms: contacts teleporting
//! between slots, tap-to-click seeing a finger count from the
//! previous frame, or half-frames applied as whole.
//!
//! This module renders one frame's commit as an ordered step
//! list from the slot diff (previous vs current live set), so
//! the evdev wiring slice executes steps instead of open-coding
//! the ordering per call site. Pure and total over slot masks.

/// Maximum slots in a frame (driver slot ceiling).
pub const MAX_FRAME_SLOTS: usize = 16;

/// One ordered commit step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitStep {
    /// ABS_MT_SLOT select.
    SelectSlot {
        /// Slot index.
        slot: usize,
    },
    /// ABS_MT_TRACKING_ID assign (new contact).
    AssignTrackingId {
        /// Slot index.
        slot: usize,
        /// Tracking ID for the new contact.
        tracking_id: i32,
    },
    /// ABS_MT_TRACKING_ID = -1 (contact released).
    ReleaseTrackingId {
        /// Slot index.
        slot: usize,
    },
    /// Position/tool axes for a live slot.
    SlotAxes {
        /// Slot index.
        slot: usize,
    },
    /// BTN_TOUCH aggregate.
    BtnTouch {
        /// Whether any contact is down after this frame.
        down: bool,
    },
    /// BTN_TOOL finger-count aggregate, committed after slots.
    BtnToolCount {
        /// Live finger count after this frame.
        fingers: u32,
    },
    /// SYN_REPORT: end of frame, exactly once, always last.
    SynReport,
}

/// Slot state diff for one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameDiff {
    /// Slots live before this frame (bitmask).
    pub previous_live: u32,
    /// Slots live after this frame (bitmask).
    pub current_live: u32,
    /// Tracking ID per slot for newly-live slots; ignored for
    /// continuing/released slots.
    pub tracking_ids: [i32; MAX_FRAME_SLOTS],
    /// Live finger-tool count after this frame.
    pub fingers: u32,
}

/// A rendered commit: bounded step list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameCommit {
    steps: [Option<CommitStep>; 3 * MAX_FRAME_SLOTS + 3],
    len: usize,
}

impl FrameCommit {
    /// Steps in commit order.
    pub fn steps(&self) -> impl Iterator<Item = CommitStep> + '_ {
        self.steps[..self.len].iter().filter_map(|s| *s)
    }

    /// Number of steps.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the commit is empty (never: SYN_REPORT always
    /// terminates, even an unchanged frame the caller chose to
    /// commit).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Render the commit for `diff`.
///
/// Ordering invariants:
/// - released slots commit before new/continuing slots, so a
///   slot reused in the same frame releases its old tracking
///   ID before the new one is assigned;
/// - per slot: select, then tracking-id, then axes;
/// - released slots get select + release and no axes;
/// - BTN_TOUCH and BTN_TOOL aggregates follow all slots;
/// - SYN_REPORT is last and unique.
pub fn render_frame_commit(diff: &FrameDiff) -> FrameCommit {
    let mut steps = [None; 3 * MAX_FRAME_SLOTS + 3];
    let mut len = 0usize;
    let mut push = |step: CommitStep| {
        steps[len] = Some(step);
        len += 1;
    };
    let released = diff.previous_live & !diff.current_live;
    let continuing = diff.previous_live & diff.current_live;
    let new = diff.current_live & !diff.previous_live;
    for slot in 0..MAX_FRAME_SLOTS {
        if released & (1u32 << slot) != 0 {
            push(CommitStep::SelectSlot { slot });
            push(CommitStep::ReleaseTrackingId { slot });
        }
    }
    for slot in 0..MAX_FRAME_SLOTS {
        if new & (1u32 << slot) != 0 {
            push(CommitStep::SelectSlot { slot });
            push(CommitStep::AssignTrackingId {
                slot,
                tracking_id: diff.tracking_ids[slot],
            });
            push(CommitStep::SlotAxes { slot });
        } else if continuing & (1u32 << slot) != 0 {
            push(CommitStep::SelectSlot { slot });
            push(CommitStep::SlotAxes { slot });
        }
    }
    push(CommitStep::BtnTouch {
        down: diff.current_live != 0,
    });
    push(CommitStep::BtnToolCount {
        fingers: diff.fingers,
    });
    push(CommitStep::SynReport);
    FrameCommit { steps, len }
}

/// Whether a frame diff is a no-op the caller may skip
/// entirely (no slot change and no aggregate change implied).
pub const fn frame_is_noop(diff: &FrameDiff) -> bool {
    diff.previous_live == diff.current_live && diff.current_live == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diff(previous: u32, current: u32, fingers: u32) -> FrameDiff {
        let mut tracking_ids = [0i32; MAX_FRAME_SLOTS];
        for (i, id) in tracking_ids.iter_mut().enumerate() {
            *id = 100 + i as i32;
        }
        FrameDiff {
            previous_live: previous,
            current_live: current,
            tracking_ids,
            fingers,
        }
    }

    fn steps(commit: &FrameCommit) -> alloc::vec::Vec<CommitStep> {
        commit.steps().collect()
    }

    #[test]
    fn new_contact_select_assign_axes_then_aggregates() {
        let commit = render_frame_commit(&diff(0, 0b1, 1));
        assert_eq!(
            steps(&commit),
            alloc::vec![
                CommitStep::SelectSlot { slot: 0 },
                CommitStep::AssignTrackingId {
                    slot: 0,
                    tracking_id: 100
                },
                CommitStep::SlotAxes { slot: 0 },
                CommitStep::BtnTouch { down: true },
                CommitStep::BtnToolCount { fingers: 1 },
                CommitStep::SynReport,
            ]
        );
    }

    #[test]
    fn release_has_no_axes_and_aggregates_clear() {
        let commit = render_frame_commit(&diff(0b1, 0, 0));
        assert_eq!(
            steps(&commit),
            alloc::vec![
                CommitStep::SelectSlot { slot: 0 },
                CommitStep::ReleaseTrackingId { slot: 0 },
                CommitStep::BtnTouch { down: false },
                CommitStep::BtnToolCount { fingers: 0 },
                CommitStep::SynReport,
            ]
        );
    }

    #[test]
    fn slot_reuse_releases_before_assigning() {
        // Slot 0 released and slot 1 new in the same frame:
        // release commits first.
        let commit = render_frame_commit(&diff(0b01, 0b10, 1));
        let rendered = steps(&commit);
        let release = rendered
            .iter()
            .position(|s| matches!(s, CommitStep::ReleaseTrackingId { .. }))
            .unwrap();
        let assign = rendered
            .iter()
            .position(|s| matches!(s, CommitStep::AssignTrackingId { .. }))
            .unwrap();
        assert!(release < assign);
    }

    #[test]
    fn continuing_slot_gets_axes_without_tracking_change() {
        let commit = render_frame_commit(&diff(0b11, 0b11, 2));
        let rendered = steps(&commit);
        assert!(!rendered
            .iter()
            .any(|s| matches!(s, CommitStep::AssignTrackingId { .. })));
        assert_eq!(
            rendered
                .iter()
                .filter(|s| matches!(s, CommitStep::SlotAxes { .. }))
                .count(),
            2
        );
    }

    #[test]
    fn syn_report_last_and_unique() {
        let commit = render_frame_commit(&diff(0b101, 0b010, 1));
        let rendered = steps(&commit);
        assert_eq!(rendered.last(), Some(&CommitStep::SynReport));
        assert_eq!(
            rendered
                .iter()
                .filter(|s| matches!(s, CommitStep::SynReport))
                .count(),
            1
        );
        assert!(!commit.is_empty());
        assert_eq!(commit.len(), rendered.len());
    }

    #[test]
    fn noop_frame_detection() {
        assert!(frame_is_noop(&diff(0, 0, 0)));
        assert!(!frame_is_noop(&diff(0b1, 0b1, 1)));
        assert!(!frame_is_noop(&diff(0, 0b1, 1)));
    }
}
