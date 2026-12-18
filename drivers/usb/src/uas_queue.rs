// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UAS queue admission (issue #833).
//!
//! BOT is one outstanding command; UAS is a queue. The queue
//! needs an admission decision that respects stream/tag depth
//! and does not let one LUN monopolise it. Pure planner here;
//! dispatch wiring is the remainder.

/// Queue state the admission decision reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UasQueueState {
    /// Depth cap from streams and tag space.
    pub depth_cap: u32,
    /// Commands currently outstanding.
    pub outstanding: u32,
    /// Outstanding on the candidate command's LUN.
    pub lun_outstanding: u32,
    /// A task-management drain is in progress.
    pub draining: bool,
}

/// Admission outcome.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    Admit,
    /// Queue full: caller waits for a completion.
    Full,
    /// This LUN holds its fair share; other LUNs go first.
    LunFairShare,
    /// Draining for abort/reset: fail fast, do not queue.
    Draining,
}

/// Fair share per LUN: half the depth (rounded up), so a
/// single-LUN device still pipelines deeply while a second
/// LUN always finds room.
pub fn lun_fair_share(depth_cap: u32) -> u32 {
    depth_cap.div_ceil(2).max(1)
}

pub fn admit(state: UasQueueState) -> Admission {
    if state.draining {
        return Admission::Draining;
    }
    if state.depth_cap == 0 || state.outstanding >= state.depth_cap {
        return Admission::Full;
    }
    // Fair-share only binds when the queue is contended: an
    // idle queue admits a single LUN up to the full depth.
    if state.lun_outstanding >= lun_fair_share(state.depth_cap)
        && state.outstanding > state.lun_outstanding
    {
        return Admission::LunFairShare;
    }
    Admission::Admit
}

/// Depth cap from stream count and tag space, at least 1 so a
/// streamless device still makes BOT-equivalent progress if
/// UAS was selected anyway.
pub fn depth_cap(streams: u32, tag_space: u32) -> u32 {
    streams.saturating_sub(1).min(tag_space).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(cap: u32, out: u32, lun: u32) -> UasQueueState {
        UasQueueState {
            depth_cap: cap,
            outstanding: out,
            lun_outstanding: lun,
            draining: false,
        }
    }

    #[test]
    fn admission_rules() {
        assert_eq!(admit(state(16, 0, 0)), Admission::Admit);
        assert_eq!(admit(state(16, 16, 16)), Admission::Full);
        assert_eq!(admit(state(0, 0, 0)), Admission::Full);
        // Single LUN alone may fill the queue.
        assert_eq!(admit(state(16, 15, 15)), Admission::Admit);
        // Contended: LUN at fair share yields.
        assert_eq!(admit(state(16, 12, 8)), Admission::LunFairShare);
        let mut draining = state(16, 0, 0);
        draining.draining = true;
        assert_eq!(admit(draining), Admission::Draining);
    }

    #[test]
    fn depth_cap_math() {
        assert_eq!(depth_cap(32, 64), 31);
        assert_eq!(depth_cap(32, 8), 8);
        assert_eq!(depth_cap(1, 64), 1);
        assert_eq!(lun_fair_share(16), 8);
        assert_eq!(lun_fair_share(1), 1);
    }
}
