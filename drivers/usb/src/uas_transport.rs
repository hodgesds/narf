// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UAS transport command lifecycle (issue #833).
//!
//! Detection, IU codecs, stream allocation, queue admission
//! and task-management IUs landed as separate modules; this
//! is the state machine that composes them into one transport:
//! a command is admitted against stream/tag depth, moves
//! through its data phase on its stream, and completes from a
//! Sense IU, a Response IU, or a task-management drain. The
//! attach cascade still binds BOT today, so this module also
//! carries the BOT-fallback decision the cascade will consult
//! — UAS is chosen only when every precondition holds, and
//! any doubt keeps the working BOT path. Pure state; the
//! live wiring supplies pipes and DMA.

/// Maximum outstanding commands the tag space allows: tags
/// are stream IDs, 1-based, and the stream allocator caps at
/// 31 usable streams on the pipes NARF negotiates.
pub const MAX_TAGS: u32 = 31;

/// Why a command was refused admission.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AdmitError {
    /// Queue is at its stream/tag depth cap.
    QueueFull,
    /// This LUN already holds its fair share of the queue.
    LunFairShare,
    /// A task-management drain is in progress; new commands
    /// wait until the device confirms the drain.
    Draining,
    /// The transport is not in the running state (not yet
    /// bound, or torn down after a reset).
    NotRunning,
    /// Zero-length data phase declared with a direction, or
    /// a data length with no direction: the Command IU would
    /// contradict itself on the wire.
    BadDataPhase,
}

/// Data direction of a command's data phase.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DataDirection {
    None,
    In,
    Out,
}

/// One outstanding command, tracked by tag.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Outstanding {
    pub tag: u32,
    pub lun: u8,
    pub direction: DataDirection,
    /// Bytes the device still owes (IN) or the host still
    /// owes (OUT) in the data phase.
    pub data_remaining: u32,
    /// A task-management abort has been issued for this tag;
    /// its completion arrives as a Response IU, not Sense.
    pub aborting: bool,
}

/// How a command completed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Completion {
    /// Sense IU with GOOD status: data phase finished.
    Good { tag: u32, lun: u8, residual: u32 },
    /// Sense IU with CHECK CONDITION: sense data follows in
    /// the IU payload; the caller copies it out.
    CheckCondition { tag: u32, lun: u8, residual: u32 },
    /// Response IU confirming a task-management function.
    TaskManaged { tag: u32, lun: u8 },
    /// The device answered for a tag the host does not hold:
    /// a protocol violation the caller must treat as a
    /// transport reset trigger, never as a completion.
    UnknownTag { tag: u32 },
}

/// SCSI status byte values the Sense IU carries.
pub const STATUS_GOOD: u8 = 0x00;
pub const STATUS_CHECK_CONDITION: u8 = 0x02;
pub const STATUS_BUSY: u8 = 0x08;
pub const STATUS_TASK_SET_FULL: u8 = 0x28;

/// Transport state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportState {
    /// Bound, queue accepting commands.
    Running,
    /// Task-management drain (reset/abort-all) in flight.
    Draining,
    /// Torn down; only rebind revives it.
    Dead,
}

/// The UAS transport core: tag allocation, admission, data
/// phase accounting and completion classification.
#[derive(Clone, Debug)]
pub struct UasTransport {
    state: TransportState,
    depth_cap: u32,
    outstanding: [Option<Outstanding>; MAX_TAGS as usize],
}

impl UasTransport {
    /// `streams` is the negotiated usable stream count;
    /// depth is the smaller of streams and tag space, and a
    /// transport with fewer than two streams is refused
    /// outright (single-stream UAS is BOT with extra steps).
    pub fn new(streams: u32) -> Option<Self> {
        if streams < 2 {
            return None;
        }
        Some(Self {
            state: TransportState::Running,
            depth_cap: streams.min(MAX_TAGS),
            outstanding: [None; MAX_TAGS as usize],
        })
    }

    pub fn state(&self) -> TransportState {
        self.state
    }

    pub fn depth_cap(&self) -> u32 {
        self.depth_cap
    }

    pub fn outstanding_count(&self) -> u32 {
        self.outstanding
            .iter()
            .filter(|slot| slot.is_some())
            .count() as u32
    }

    fn lun_outstanding(&self, lun: u8) -> u32 {
        self.outstanding
            .iter()
            .filter(|slot| slot.is_some_and(|cmd| cmd.lun == lun))
            .count() as u32
    }

    /// Per-LUN fair share: no LUN may hold more than half the
    /// queue (rounded up), so a second LUN always makes
    /// progress.
    pub fn lun_fair_share(&self) -> u32 {
        self.depth_cap.div_ceil(2)
    }

    /// Admit a command and allocate its tag (= stream ID).
    /// Tags are allocated lowest-first so stream usage is
    /// dense and deterministic under test.
    pub fn admit(
        &mut self,
        lun: u8,
        direction: DataDirection,
        data_len: u32,
    ) -> Result<u32, AdmitError> {
        match self.state {
            TransportState::Running => {}
            TransportState::Draining => return Err(AdmitError::Draining),
            TransportState::Dead => return Err(AdmitError::NotRunning),
        }
        if (direction == DataDirection::None) != (data_len == 0) {
            return Err(AdmitError::BadDataPhase);
        }
        if self.outstanding_count() >= self.depth_cap {
            return Err(AdmitError::QueueFull);
        }
        if self.lun_outstanding(lun) >= self.lun_fair_share() {
            return Err(AdmitError::LunFairShare);
        }
        let index = self
            .outstanding
            .iter()
            .take(self.depth_cap as usize)
            .position(|slot| slot.is_none())
            .ok_or(AdmitError::QueueFull)?;
        let tag = (index + 1) as u32;
        self.outstanding[index] = Some(Outstanding {
            tag,
            lun,
            direction,
            data_remaining: data_len,
            aborting: false,
        });
        Ok(tag)
    }

    fn find_mut(&mut self, tag: u32) -> Option<&mut Outstanding> {
        self.outstanding
            .iter_mut()
            .flatten()
            .find(|cmd| cmd.tag == tag)
    }

    /// Account data-phase progress on a tag's stream. Moving
    /// more bytes than remain is a device/host bug and is
    /// refused rather than wrapping the residual.
    pub fn data_progress(&mut self, tag: u32, bytes: u32) -> Result<u32, AdmitError> {
        let cmd = self.find_mut(tag).ok_or(AdmitError::NotRunning)?;
        if bytes > cmd.data_remaining {
            return Err(AdmitError::BadDataPhase);
        }
        cmd.data_remaining -= bytes;
        Ok(cmd.data_remaining)
    }

    /// Complete a command from its Sense IU. The residual is
    /// whatever data phase never moved. TASK SET FULL and
    /// BUSY are completions too — the command is done, the
    /// caller retries — but they classify as CheckCondition
    /// shape so the retry path is shared; the status byte is
    /// preserved by the caller from the IU.
    pub fn complete_sense(&mut self, tag: u32, status: u8) -> Completion {
        let Some(index) = self
            .outstanding
            .iter()
            .position(|slot| slot.is_some_and(|cmd| cmd.tag == tag))
        else {
            return Completion::UnknownTag { tag };
        };
        let cmd = self.outstanding[index].take().expect("position found");
        if status == STATUS_GOOD {
            Completion::Good {
                tag,
                lun: cmd.lun,
                residual: cmd.data_remaining,
            }
        } else {
            Completion::CheckCondition {
                tag,
                lun: cmd.lun,
                residual: cmd.data_remaining,
            }
        }
    }

    /// Mark a tag aborting (task-management ABORT TASK issued
    /// for it). The tag stays allocated until the Response IU
    /// confirms, because the device may still move data on
    /// its stream until then.
    pub fn begin_abort(&mut self, tag: u32) -> Result<(), AdmitError> {
        let cmd = self.find_mut(tag).ok_or(AdmitError::NotRunning)?;
        cmd.aborting = true;
        Ok(())
    }

    /// Complete a tag from a task-management Response IU.
    /// A response for a tag that was never aborting is still
    /// accepted as the completion (the device is the source
    /// of truth for its task set), but an unknown tag is a
    /// protocol violation.
    pub fn complete_response(&mut self, tag: u32) -> Completion {
        let Some(index) = self
            .outstanding
            .iter()
            .position(|slot| slot.is_some_and(|cmd| cmd.tag == tag))
        else {
            return Completion::UnknownTag { tag };
        };
        let cmd = self.outstanding[index].take().expect("position found");
        Completion::TaskManaged { tag, lun: cmd.lun }
    }

    /// Begin a drain (logical-unit reset or abort-all): no
    /// new admissions until every outstanding command has
    /// completed or the caller declares the transport dead.
    pub fn begin_drain(&mut self) {
        if self.state == TransportState::Running {
            self.state = TransportState::Draining;
        }
    }

    /// End a drain once the queue is empty; returns whether
    /// the transport is running again. Ending a drain with
    /// commands still outstanding is refused — those tags
    /// would leak.
    pub fn end_drain(&mut self) -> bool {
        if self.state == TransportState::Draining && self.outstanding_count() == 0 {
            self.state = TransportState::Running;
            true
        } else {
            false
        }
    }

    /// Tear the transport down (disconnect, reset failure,
    /// unknown-tag protocol violation). Outstanding tags are
    /// returned as a count so the caller can fail exactly
    /// that many commands upward.
    pub fn teardown(&mut self) -> u32 {
        let count = self.outstanding_count();
        self.outstanding = [None; MAX_TAGS as usize];
        self.state = TransportState::Dead;
        count
    }
}

/// Preconditions the attach cascade checks before choosing
/// UAS over BOT for an interface.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UasPreconditions {
    /// The interface offers a UAS alternate setting.
    pub has_uas_alt_setting: bool,
    /// The host controller can do bulk streams.
    pub host_can_stream: bool,
    /// Negotiated usable streams (0 when negotiation failed).
    pub negotiated_streams: u32,
    /// The device is not on the UAS quirk denylist (devices
    /// known to lie about UAS support; BOT for them).
    pub quirk_denied: bool,
}

/// Which transport the attach cascade binds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportChoice {
    Uas,
    Bot,
}

/// Choose UAS only when every precondition holds; any doubt
/// keeps BOT, which always works. This mirrors Linux
/// `uas_use_uas_driver` (streams required) plus the quirk
/// denylist Linux carries in `uas-detect.h`.
pub fn choose_transport(pre: UasPreconditions) -> TransportChoice {
    if pre.has_uas_alt_setting
        && pre.host_can_stream
        && pre.negotiated_streams >= 2
        && !pre.quirk_denied
    {
        TransportChoice::Uas
    } else {
        TransportChoice::Bot
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_tags_and_fair_share() {
        let mut uas = UasTransport::new(4).unwrap();
        assert_eq!(uas.depth_cap(), 4);
        assert_eq!(uas.lun_fair_share(), 2);
        let t1 = uas.admit(0, DataDirection::In, 512).unwrap();
        let t2 = uas.admit(0, DataDirection::Out, 512).unwrap();
        assert_eq!((t1, t2), (1, 2));
        // LUN 0 holds its fair share; LUN 1 still progresses.
        assert_eq!(
            uas.admit(0, DataDirection::In, 512),
            Err(AdmitError::LunFairShare)
        );
        assert!(uas.admit(1, DataDirection::In, 512).is_ok());
        assert!(uas.admit(2, DataDirection::None, 0).is_ok());
        assert_eq!(
            uas.admit(3, DataDirection::In, 512),
            Err(AdmitError::QueueFull)
        );
        assert_eq!(
            uas.admit(3, DataDirection::None, 512),
            Err(AdmitError::BadDataPhase)
        );
    }

    #[test]
    fn completion_paths() {
        let mut uas = UasTransport::new(8).unwrap();
        let tag = uas.admit(0, DataDirection::In, 1024).unwrap();
        assert_eq!(uas.data_progress(tag, 512), Ok(512));
        assert_eq!(uas.data_progress(tag, 1024), Err(AdmitError::BadDataPhase));
        assert_eq!(
            uas.complete_sense(tag, STATUS_GOOD),
            Completion::Good {
                tag,
                lun: 0,
                residual: 512
            }
        );
        // Tag is reusable after completion.
        let tag2 = uas.admit(0, DataDirection::In, 512).unwrap();
        assert_eq!(tag2, tag);
        assert_eq!(
            uas.complete_sense(tag2, STATUS_CHECK_CONDITION),
            Completion::CheckCondition {
                tag: tag2,
                lun: 0,
                residual: 512
            }
        );
        assert_eq!(
            uas.complete_sense(99, STATUS_GOOD),
            Completion::UnknownTag { tag: 99 }
        );
    }

    #[test]
    fn abort_drain_and_teardown() {
        let mut uas = UasTransport::new(4).unwrap();
        let tag = uas.admit(0, DataDirection::Out, 512).unwrap();
        uas.begin_abort(tag).unwrap();
        uas.begin_drain();
        assert_eq!(
            uas.admit(1, DataDirection::In, 512),
            Err(AdmitError::Draining)
        );
        assert!(!uas.end_drain());
        assert_eq!(
            uas.complete_response(tag),
            Completion::TaskManaged { tag, lun: 0 }
        );
        assert!(uas.end_drain());
        assert_eq!(uas.state(), TransportState::Running);

        let _ = uas.admit(0, DataDirection::In, 512).unwrap();
        assert_eq!(uas.teardown(), 1);
        assert_eq!(
            uas.admit(0, DataDirection::In, 512),
            Err(AdmitError::NotRunning)
        );
    }

    #[test]
    fn transport_choice_never_gambles() {
        let good = UasPreconditions {
            has_uas_alt_setting: true,
            host_can_stream: true,
            negotiated_streams: 16,
            quirk_denied: false,
        };
        assert_eq!(choose_transport(good), TransportChoice::Uas);
        for broken in [
            UasPreconditions {
                has_uas_alt_setting: false,
                ..good
            },
            UasPreconditions {
                host_can_stream: false,
                ..good
            },
            UasPreconditions {
                negotiated_streams: 1,
                ..good
            },
            UasPreconditions {
                quirk_denied: true,
                ..good
            },
        ] {
            assert_eq!(choose_transport(broken), TransportChoice::Bot);
        }
        assert!(UasTransport::new(1).is_none());
    }
}
