// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! mt76 RX GRO eligibility and aggregation decision (Refs #2937).
//!
//! Divergence 6 of the mt76 RX audit: no GRO. Every received
//! frame is delivered individually, so a bulk TCP download
//! pays full per-frame stack cost — one of the matched-
//! against-Linux throughput gaps. Linux mt76 marks frames for
//! GRO when they are eligible (TCP, checksum verified or
//! offloaded, not fragmented, same flow) and the network core
//! aggregates them; ineligible frames bypass aggregation
//! without flushing unrelated flows.
//!
//! This module is the eligibility + aggregation decision,
//! pure: given per-frame facts it decides GRO candidacy, and
//! given a run of candidate frames it decides where
//! aggregation must break (flow change, sequence gap, PSH,
//! size ceiling). The RX wiring slice feeds the aggregator;
//! the break rules — where GRO bugs turn into reordered or
//! merged-across-flows traffic — are pinned here.

/// Per-frame facts for GRO eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroFrameFacts {
    /// Payload is TCP (GRO aggregates TCP only here).
    pub is_tcp: bool,
    /// IP checksum verified by hardware or software.
    pub csum_verified: bool,
    /// Frame is an IP fragment (never aggregate).
    pub fragmented: bool,
    /// TCP PSH flag set (flush point).
    pub psh: bool,
    /// TCP FIN/RST set (never aggregate past).
    pub fin_or_rst: bool,
    /// Payload length in bytes.
    pub payload_len: u32,
    /// Flow identifier (hash of the 4-tuple).
    pub flow_id: u32,
    /// TCP sequence number of the first payload byte.
    pub seq: u32,
}

/// Why a frame cannot join a GRO aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroIneligible {
    /// Not TCP.
    NotTcp,
    /// Checksum not verified.
    CsumUnverified,
    /// IP fragment.
    Fragmented,
    /// FIN/RST: connection teardown must not be merged.
    FinOrRst,
    /// Empty payload (pure ACK): nothing to aggregate.
    EmptyPayload,
}

/// GRO aggregate size ceiling (bytes of payload), matching
/// the usual 64K GRO limit.
pub const GRO_MAX_AGGREGATE_BYTES: u32 = 65_535;
/// Maximum frames per aggregate.
pub const GRO_MAX_FRAMES: u32 = 64;

/// Decide whether a frame may enter GRO at all.
pub fn gro_eligibility(facts: &GroFrameFacts) -> Result<(), GroIneligible> {
    if !facts.is_tcp {
        return Err(GroIneligible::NotTcp);
    }
    if facts.fragmented {
        return Err(GroIneligible::Fragmented);
    }
    if !facts.csum_verified {
        return Err(GroIneligible::CsumUnverified);
    }
    if facts.fin_or_rst {
        return Err(GroIneligible::FinOrRst);
    }
    if facts.payload_len == 0 {
        return Err(GroIneligible::EmptyPayload);
    }
    Ok(())
}

/// What to do with one frame relative to the open aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroAction {
    /// Append to the open aggregate.
    Append,
    /// Flush the open aggregate, then start a new one with
    /// this frame.
    FlushAndStart,
    /// Flush the open aggregate and deliver this frame
    /// unaggregated (ineligible or PSH-terminated).
    FlushAndDeliver,
    /// Deliver unaggregated; no aggregate open.
    Deliver,
}

/// Stateful GRO aggregator for one RX queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroAggregator {
    open_flow: Option<u32>,
    next_seq: u32,
    aggregate_bytes: u32,
    aggregate_frames: u32,
    /// Aggregates flushed (diagnostic).
    pub flushed: u32,
    /// Frames appended to aggregates (diagnostic).
    pub appended: u32,
}

impl GroAggregator {
    /// New aggregator, nothing open.
    pub const fn new() -> Self {
        Self {
            open_flow: None,
            next_seq: 0,
            aggregate_bytes: 0,
            aggregate_frames: 0,
            flushed: 0,
            appended: 0,
        }
    }

    /// Whether an aggregate is open.
    pub const fn has_open(&self) -> bool {
        self.open_flow.is_some()
    }

    fn start(&mut self, facts: &GroFrameFacts) {
        self.open_flow = Some(facts.flow_id);
        self.next_seq = facts.seq.wrapping_add(facts.payload_len);
        self.aggregate_bytes = facts.payload_len;
        self.aggregate_frames = 1;
    }

    fn flush(&mut self) {
        if self.open_flow.is_some() {
            self.flushed = self.flushed.saturating_add(1);
        }
        self.open_flow = None;
        self.aggregate_bytes = 0;
        self.aggregate_frames = 0;
    }

    /// Feed one frame, returning the action for the caller.
    ///
    /// Aggregation breaks on: ineligible frame, flow change,
    /// sequence gap/overlap (anything but exact continuation),
    /// PSH on the *previous* frame having already flushed, and
    /// the size/frame ceilings. A PSH frame itself appends,
    /// then the aggregate flushes immediately after it.
    pub fn feed(&mut self, facts: GroFrameFacts) -> GroAction {
        if gro_eligibility(&facts).is_err() {
            if self.has_open() {
                self.flush();
                return GroAction::FlushAndDeliver;
            }
            return GroAction::Deliver;
        }
        match self.open_flow {
            None => {
                self.start(&facts);
                if facts.psh {
                    self.flush();
                    return GroAction::FlushAndDeliver;
                }
                GroAction::Append
            }
            Some(flow) => {
                let continues = flow == facts.flow_id && facts.seq == self.next_seq;
                let fits = self.aggregate_bytes + facts.payload_len <= GRO_MAX_AGGREGATE_BYTES
                    && self.aggregate_frames < GRO_MAX_FRAMES;
                if continues && fits {
                    self.next_seq = facts.seq.wrapping_add(facts.payload_len);
                    self.aggregate_bytes += facts.payload_len;
                    self.aggregate_frames += 1;
                    self.appended = self.appended.saturating_add(1);
                    if facts.psh {
                        self.flush();
                        return GroAction::FlushAndDeliver;
                    }
                    GroAction::Append
                } else {
                    self.flush();
                    self.start(&facts);
                    if facts.psh {
                        self.flush();
                        return GroAction::FlushAndDeliver;
                    }
                    GroAction::FlushAndStart
                }
            }
        }
    }

    /// Flush any open aggregate (poll end / NAPI completion).
    /// Returns whether one was flushed.
    pub fn flush_open(&mut self) -> bool {
        let had = self.has_open();
        self.flush();
        had
    }
}

impl Default for GroAggregator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(flow: u32, seq: u32, len: u32) -> GroFrameFacts {
        GroFrameFacts {
            is_tcp: true,
            csum_verified: true,
            fragmented: false,
            psh: false,
            fin_or_rst: false,
            payload_len: len,
            flow_id: flow,
            seq,
        }
    }

    #[test]
    fn eligibility_matrix() {
        assert!(gro_eligibility(&frame(1, 0, 100)).is_ok());
        let mut f = frame(1, 0, 100);
        f.is_tcp = false;
        assert_eq!(gro_eligibility(&f), Err(GroIneligible::NotTcp));
        let mut f = frame(1, 0, 100);
        f.fragmented = true;
        assert_eq!(gro_eligibility(&f), Err(GroIneligible::Fragmented));
        let mut f = frame(1, 0, 100);
        f.csum_verified = false;
        assert_eq!(gro_eligibility(&f), Err(GroIneligible::CsumUnverified));
        let mut f = frame(1, 0, 100);
        f.fin_or_rst = true;
        assert_eq!(gro_eligibility(&f), Err(GroIneligible::FinOrRst));
        assert_eq!(
            gro_eligibility(&frame(1, 0, 0)),
            Err(GroIneligible::EmptyPayload)
        );
    }

    #[test]
    fn sequential_same_flow_aggregates() {
        let mut gro = GroAggregator::new();
        assert_eq!(gro.feed(frame(1, 0, 1000)), GroAction::Append);
        assert_eq!(gro.feed(frame(1, 1000, 1000)), GroAction::Append);
        assert_eq!(gro.feed(frame(1, 2000, 500)), GroAction::Append);
        assert!(gro.has_open());
        assert!(gro.flush_open());
        assert!(!gro.flush_open());
        assert_eq!(gro.appended, 2);
    }

    #[test]
    fn flow_change_and_seq_gap_break_aggregation() {
        let mut gro = GroAggregator::new();
        gro.feed(frame(1, 0, 1000));
        assert_eq!(gro.feed(frame(2, 0, 1000)), GroAction::FlushAndStart);
        assert_eq!(gro.feed(frame(2, 5000, 1000)), GroAction::FlushAndStart);
        // Overlap/retransmit also breaks.
        assert_eq!(gro.feed(frame(2, 5500, 1000)), GroAction::FlushAndStart);
    }

    #[test]
    fn psh_flushes_after_appending() {
        let mut gro = GroAggregator::new();
        gro.feed(frame(1, 0, 1000));
        let mut psh = frame(1, 1000, 200);
        psh.psh = true;
        assert_eq!(gro.feed(psh), GroAction::FlushAndDeliver);
        assert!(!gro.has_open());
    }

    #[test]
    fn ineligible_frame_flushes_and_delivers() {
        let mut gro = GroAggregator::default();
        gro.feed(frame(1, 0, 1000));
        let mut udp = frame(1, 1000, 100);
        udp.is_tcp = false;
        assert_eq!(gro.feed(udp), GroAction::FlushAndDeliver);
        assert_eq!(gro.feed(udp), GroAction::Deliver);
    }

    #[test]
    fn size_ceiling_breaks_aggregation() {
        let mut gro = GroAggregator::new();
        let big = GRO_MAX_AGGREGATE_BYTES - 100;
        gro.feed(frame(1, 0, big));
        assert_eq!(gro.feed(frame(1, big, 1000)), GroAction::FlushAndStart);
    }
}
