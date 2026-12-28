// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The TCP tracker: `net/netfilter/nf_conntrack_proto_tcp.c`.
//!
//! A tracked connection is seen from the middle. For each direction the
//! tracker keeps what the sender may send and has sent ([`Peer`]), from the
//! sequence numbers, acknowledgements (SACK blocks included) and windows that
//! pass, and holds every segment against that ([`TcpTrack::in_window`],
//! `tcp_in_window`). One outside is invalid: it changes nothing and does not
//! keep the connection alive. The others move the connection through
//! [`TRANSITIONS`].
//!
//! Based on "Real Stateful TCP Packet Filtering in IP Filter" by Guido van
//! Rooij, as Linux has it.

use core::sync::atomic::Ordering;

use narf_lib::sysctl::conntrack::{timeout_ns, Tunables};

use super::{ConntrackEntry, Outcome};
use crate::netfilter::Address;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;
const URG: u8 = 0x20;
/// The flags that no combination is wrong for: ECE, CWR and PSH.
const ANY: u8 = 0x80 | 0x40 | 0x08;

/// `enum tcp_conntrack`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum TcpCtState {
    /// Nothing was seen yet.
    None = 0,
    /// A SYN was seen.
    SynSent,
    /// A SYN/ACK was seen.
    SynRecv,
    /// An ACK was seen.
    Established,
    /// A FIN was seen.
    FinWait,
    /// An ACK after the FIN.
    CloseWait,
    /// A FIN after the FIN.
    LastAck,
    /// The last ACK.
    TimeWait,
    /// A RST.
    Close,
    /// A SYN from the other side too: a simultaneous open.
    SynSent2,
}

impl TcpCtState {
    const ALL: [Self; 10] = [
        Self::None,
        Self::SynSent,
        Self::SynRecv,
        Self::Established,
        Self::FinWait,
        Self::CloseWait,
        Self::LastAck,
        Self::TimeWait,
        Self::Close,
        Self::SynSent2,
    ];

    /// `tcp_conntrack_names`.
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::SynSent => "SYN_SENT",
            Self::SynRecv => "SYN_RECV",
            Self::Established => "ESTABLISHED",
            Self::FinWait => "FIN_WAIT",
            Self::CloseWait => "CLOSE_WAIT",
            Self::LastAck => "LAST_ACK",
            Self::TimeWait => "TIME_WAIT",
            Self::Close => "CLOSE",
            Self::SynSent2 => "SYN_SENT2",
        }
    }

    /// `tcp_can_early_drop`: the connection is ending.
    pub(super) fn is_ending(self) -> bool {
        matches!(
            self,
            Self::FinWait | Self::CloseWait | Self::LastAck | Self::TimeWait | Self::Close
        )
    }

    /// `tcp_timeouts`, in nanoseconds.
    fn timeout(self, sysctl: &Tunables) -> u64 {
        timeout_ns(match self {
            // Never kept.
            Self::None | Self::SynSent => &sysctl.tcp_syn_sent,
            Self::SynRecv => &sysctl.tcp_syn_recv,
            Self::Established => &sysctl.tcp_established,
            Self::FinWait => &sysctl.tcp_fin_wait,
            Self::CloseWait => &sysctl.tcp_close_wait,
            Self::LastAck => &sysctl.tcp_last_ack,
            Self::TimeWait => &sysctl.tcp_time_wait,
            Self::Close => &sysctl.tcp_close,
            // Has no key.
            Self::SynSent2 => return 120 * 1_000_000_000,
        })
    }
}

/// What a segment does, by its flags (`enum tcp_bit_set`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    Syn = 0,
    SynAck,
    Fin,
    Ack,
    Rst,
    None,
}

/// Entries of [`TRANSITIONS`] that are no state: the packet is invalid, or it
/// may be either, so it passes but changes nothing (`sIV`, `sIG`).
const IV: u8 = 10;
const IG: u8 = 11;

/// `tcp_conntracks`: the next state, by direction, kind of segment and state.
/// The segment is in the window, and the state is that of the connection as it
/// looks from the middle: what passed here may not have arrived.
#[rustfmt::skip]
const TRANSITIONS: [[[u8; 10]; 6]; 2] = {
    const SS: u8 = TcpCtState::SynSent as u8;
    const SR: u8 = TcpCtState::SynRecv as u8;
    const ES: u8 = TcpCtState::Established as u8;
    const FW: u8 = TcpCtState::FinWait as u8;
    const CW: u8 = TcpCtState::CloseWait as u8;
    const LA: u8 = TcpCtState::LastAck as u8;
    const TW: u8 = TcpCtState::TimeWait as u8;
    const CL: u8 = TcpCtState::Close as u8;
    const S2: u8 = TcpCtState::SynSent2 as u8;
    [
        // From the side that opened the connection.
        [
            //         NO  SS  SR  ES  FW  CW  LA  TW  CL  S2
            /* SYN */ [SS, SS, IG, IG, IG, IG, IG, SS, SS, S2],
            /* S/A */ [IV, IV, SR, IV, IV, IV, IV, IV, IV, SR],
            /* FIN */ [IV, IV, FW, FW, LA, LA, LA, TW, CL, IV],
            /* ACK */ [ES, IV, ES, ES, CW, CW, TW, TW, CL, IV],
            /* RST */ [IV, CL, CL, CL, CL, CL, CL, CL, CL, CL],
            /* ... */ [IV, IV, IV, IV, IV, IV, IV, IV, IV, IV],
        ],
        // From the side that answers.
        [
            //         NO  SS  SR  ES  FW  CW  LA  TW  CL  S2
            /* SYN */ [IV, S2, IV, IV, IV, IV, IV, SS, IV, S2],
            /* S/A */ [IV, SR, IG, IG, IG, IG, IG, IG, IG, SR],
            /* FIN */ [IV, IV, FW, FW, LA, LA, LA, TW, CL, IV],
            /* ACK */ [IV, IG, SR, ES, CW, CW, TW, TW, CL, IG],
            /* RST */ [IV, CL, CL, CL, CL, CL, CL, CL, CL, CL],
            /* ... */ [IV, IV, IV, IV, IV, IV, IV, IV, IV, IV],
        ],
    ]
};

/// `before`: `a` is an earlier sequence number than `b`.
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// `after`.
fn after(a: u32, b: u32) -> bool {
    before(b, a)
}

/// A TCP segment, or the several that GRO or GSO made one packet of.
#[derive(Copy, Clone, Debug)]
pub(in crate::netfilter) struct Segment<'a> {
    seq: u32,
    ack: u32,
    /// The window as it is in the header, not scaled.
    window: u16,
    flags: u8,
    options: &'a [u8],
    /// `segment_seq_plus_len`: the sequence number after the segment.
    end: u32,
}

impl<'a> Segment<'a> {
    /// The segment that `body` is, all of the datagram after the IP header.
    /// `None` when the header is cut short or its flags do not go together
    /// (`tcp_error`, but for the checksum).
    pub(in crate::netfilter) fn parse(body: &'a [u8]) -> Option<Self> {
        let header = usize::from(*body.get(12)? >> 4) * 4;
        let options = body.get(..header)?.get(20..)?;
        let word =
            |at: usize| u32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
        let (seq, flags) = (word(4), body[13]);
        if !flags_are_valid(flags) {
            return None;
        }
        let control = u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
        Some(Self {
            seq,
            ack: word(8),
            window: u16::from_be_bytes([body[14], body[15]]),
            flags,
            options,
            end: seq
                .wrapping_add((body.len() - header) as u32)
                .wrapping_add(control),
        })
    }

    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// `get_conntrack_index`.
    fn kind(&self) -> Kind {
        if self.has(RST) {
            Kind::Rst
        } else if self.has(SYN) {
            if self.has(ACK) {
                Kind::SynAck
            } else {
                Kind::Syn
            }
        } else if self.has(FIN) {
            Kind::Fin
        } else if self.has(ACK) {
            Kind::Ack
        } else {
            Kind::None
        }
    }

    /// `tcp_sack`: the highest sequence number that the segment acknowledges,
    /// by itself or in a SACK block.
    fn highest_ack(&self) -> u32 {
        let mut highest = self.ack;
        for (kind, data) in options(self.options) {
            let blocks = data.chunks_exact(8);
            if kind == TCPOPT_SACK && data.len() >= 8 && blocks.remainder().is_empty() {
                for block in blocks {
                    let right = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
                    if after(right, highest) {
                        highest = right;
                    }
                }
                break;
            }
        }
        highest
    }
}

/// `tcp_valid_flags`.
fn flags_are_valid(flags: u8) -> bool {
    const SYN_URG: u8 = SYN | URG;
    const SYN_ACK: u8 = SYN | ACK;
    const RST_ACK: u8 = RST | ACK;
    const FIN_ACK: u8 = FIN | ACK;
    const FIN_ACK_URG: u8 = FIN_ACK | URG;
    const ACK_URG: u8 = ACK | URG;
    matches!(
        flags & !ANY,
        SYN | SYN_URG | SYN_ACK | RST | RST_ACK | FIN_ACK | FIN_ACK_URG | ACK | ACK_URG
    )
}

const TCPOPT_EOL: u8 = 0;
const TCPOPT_NOP: u8 = 1;
const TCPOPT_WINDOW: u8 = 3;
const TCPOPT_SACK_PERM: u8 = 4;
const TCPOPT_SACK: u8 = 5;
/// `TCP_MAX_WSCALE` (RFC 7323, 2.3).
const MAX_WSCALE: u8 = 14;

/// The options of a header, each with its data, up to the first that is no
/// good.
fn options(mut rest: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    core::iter::from_fn(move || loop {
        match *rest {
            [] | [TCPOPT_EOL, ..] | [_] => return None,
            [TCPOPT_NOP, ref after @ ..] => rest = after,
            [kind, len, ..] => {
                let option = rest.get(2..usize::from(len))?;
                rest = &rest[usize::from(len)..];
                return Some((kind, option));
            }
        }
    })
}

/// `IP_CT_TCP_FLAG_*` (`include/uapi/linux/netfilter/nf_conntrack_tcp.h`).
pub const FLAG_WINDOW_SCALE: u8 = 0x01;
pub const FLAG_SACK_PERM: u8 = 0x02;
/// The side sent its FIN first.
pub const FLAG_CLOSE_INIT: u8 = 0x04;
pub const FLAG_BE_LIBERAL: u8 = 0x08;
pub const FLAG_DATA_UNACKNOWLEDGED: u8 = 0x10;
/// [`Peer::max_ack`] was set.
pub const FLAG_MAXACK_SET: u8 = 0x20;
/// The answer to a SYN that was let through may be a challenge ACK (RFC 5961).
const FLAG_EXP_CHALLENGE_ACK: u8 = 0x40;
const FLAG_SIMULTANEOUS_OPEN: u8 = 0x80;

/// `struct ip_ct_tcp_state`: what was seen of one side.
#[derive(Copy, Clone, Debug, Default)]
pub struct Peer {
    /// `td_end`: the highest end of what it sent.
    end: u32,
    /// `td_maxend`: the highest end of what it may send.
    max_end: u32,
    /// `td_maxwin`: the largest window that it offered; 0 when nothing was
    /// seen of it.
    max_window: u32,
    /// `td_maxack`: the highest acknowledgement that it sent.
    max_ack: u32,
    /// `td_scale`: by how much its window is scaled.
    pub scale: u8,
    /// `FLAG_*`.
    pub flags: u8,
}

/// `MAXACKWINCONST`.
const MIN_ACK_WINDOW: u32 = 66_000;

impl Peer {
    /// `tcp_options`: what the options of its SYN say. Without any, nothing
    /// changes.
    fn read_options(&mut self, seg: &Segment<'_>) {
        if seg.options.is_empty() {
            return;
        }
        self.scale = 0;
        self.flags &= FLAG_BE_LIBERAL;
        for (kind, data) in options(seg.options) {
            match (kind, data) {
                (TCPOPT_SACK_PERM, []) => self.flags |= FLAG_SACK_PERM,
                (TCPOPT_WINDOW, [scale]) => {
                    self.scale = (*scale).min(MAX_WSCALE);
                    self.flags |= FLAG_WINDOW_SCALE;
                }
                _ => {}
            }
        }
    }

    /// `nf_ct_tcp_state_reset`.
    fn reset(&mut self) {
        *self = Self {
            flags: self.flags & FLAG_BE_LIBERAL,
            ..Self::default()
        };
    }

    /// `MAXACKWINDOW`: how far behind its acknowledgements may be.
    fn ack_window(&self) -> u32 {
        self.max_window.max(MIN_ACK_WINDOW)
    }
}

/// What the window check makes of a segment (`enum nf_ct_tcp_action`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Window {
    Accept,
    /// It passes as the connection's, and changes nothing.
    Ignore,
    Invalid,
}

/// What the state machine makes of a RST.
enum Reset {
    /// The connection is closed if the RST is in the window.
    Check,
    /// The same, but it may be an answer to a challenge: the connection stays
    /// as it is.
    Keep,
    /// The connection is closed, wherever the RST is.
    Close,
    Invalid,
}

/// `struct ip_ct_tcp`.
#[derive(Copy, Clone, Debug)]
pub struct TcpTrack {
    /// Of the side that opened the connection, and of the one that answers.
    pub seen: [Peer; 2],
    pub state: TcpCtState,
    // The last segment: of which direction and kind, and what was in it.
    last_dir: usize,
    last_kind: Kind,
    last_seq: u32,
    last_ack: u32,
    last_end: u32,
    last_window: u16,
    /// How often the last ACK came again.
    retransmits: u8,
    // What the options of a SYN say that was let through out of turn.
    last_scale: u8,
    last_flags: u8,
}

impl TcpTrack {
    /// `tcp_new`: a connection that begins with `seg`, a SYN or, when `loose`,
    /// an ACK in the middle of it.
    pub(in crate::netfilter) fn new(seg: &Segment<'_>, loose: bool) -> Option<Self> {
        let next = TRANSITIONS[0][seg.kind() as usize][TcpCtState::None as usize];
        let mut opener = Peer {
            end: seg.end,
            max_end: seg.end,
            max_window: u32::from(seg.window).max(1),
            ..Peer::default()
        };
        let mut answerer = Peer::default();
        if next == TcpCtState::SynSent as u8 {
            opener.read_options(seg);
        } else if next == TcpCtState::Established as u8 && loose {
            // Its history is lost, so the window scaling is not known.
            opener.max_end = seg.end.wrapping_add(opener.max_window);
            opener.flags = FLAG_SACK_PERM | FLAG_BE_LIBERAL;
            answerer.flags = opener.flags;
        } else {
            return None;
        }
        Some(Self {
            seen: [opener, answerer],
            state: TcpCtState::None,
            last_dir: 0,
            last_kind: Kind::None,
            last_seq: 0,
            last_ack: 0,
            last_end: 0,
            last_window: 0,
            retransmits: 0,
            last_scale: 0,
            last_flags: 0,
        })
    }

    /// `nf_nat_may_kill`, `nf_seq_has_advanced`: whether this connection, of which
    /// only the SYN was seen, may take the place of `old`. That has ended, and what
    /// is still on its way to it is not in the window of this one.
    pub(super) fn may_succeed(&self, old: &Self) -> bool {
        self.state == TcpCtState::SynSent
            && old.state >= TcpCtState::TimeWait
            && after(self.seen[0].end, old.seen[0].end)
    }

    /// `nf_ct_tcp_fixup`: segments passed that were not seen. An open connection
    /// goes on, by windows that the next ones tell.
    pub(super) fn forget_windows(&mut self) {
        if self.state == TcpCtState::Established {
            for peer in &mut self.seen {
                peer.max_window = 0;
            }
        }
    }

    /// `tcp_init_sender`: the side `dir` begins with the SYN or SYN/ACK `seg`.
    fn init_sender(&mut self, dir: usize, seg: &Segment<'_>) {
        let sender = &mut self.seen[dir];
        sender.end = seg.end;
        sender.max_end = seg.end;
        sender.max_window = u32::from(seg.window).max(1);
        sender.read_options(seg);
        // RFC 7323, 2.2: windows are scaled when both sides sent the option.
        let both = self.seen[0].flags & self.seen[1].flags & FLAG_WINDOW_SCALE != 0;
        if dir == 1 && !both {
            self.seen[0].scale = 0;
            self.seen[1].scale = 0;
        }
    }

    /// `tcp_in_window`: hold `seg` from side `dir` against the windows, and
    /// move them by it when it is in.
    ///
    /// 1. `seq <= sender.max_end`: it is allowed to send that far.
    /// 2. `end >= sender.end - receiver.max_window`: it is not all old.
    /// 3. `sack <= receiver.end`: what it acknowledges was sent.
    /// 4. `sack >= receiver.end - ack_window`: and is not long gone.
    fn in_window(
        &mut self,
        dir: usize,
        kind: Kind,
        seg: &Segment<'_>,
        sysctl: &Tunables,
    ) -> Window {
        let other = 1 - dir;
        let (mut seq, mut ack, mut end) = (seg.seq, seg.ack, seg.end);
        let mut window = u32::from(seg.window);
        let mut sack = if self.seen[other].flags & FLAG_SACK_PERM != 0 {
            seg.highest_ack()
        } else {
            ack
        };

        if self.seen[dir].max_window == 0 {
            if seg.has(SYN) {
                self.init_sender(dir, seg);
                if !seg.has(ACK) {
                    // A simultaneous open.
                    return Window::Accept;
                }
            } else {
                // In the middle of a connection: go by what the segment says.
                let sender = &mut self.seen[dir];
                sender.end = end;
                sender.max_window = (window << sender.scale).max(1);
                sender.max_end = end.wrapping_add(sender.max_window);
                let receiver = &mut self.seen[other];
                if receiver.max_window == 0 {
                    // Nothing was seen of the other side.
                    receiver.end = sack;
                    receiver.max_end = sack;
                } else if sack == receiver.end.wrapping_add(1) {
                    // Likely the answer to a keepalive.
                    receiver.end = sack;
                }
            }
        } else if seg.has(SYN)
            && after(end, self.seen[dir].end)
            && matches!(self.state, TcpCtState::SynSent | TcpCtState::SynRecv)
        {
            // RFC 793: a TCP that begins anew has only to use higher sequence
            // numbers than those before.
            self.init_sender(dir, seg);
            if dir == 1 && !seg.has(ACK) {
                return Window::Accept;
            }
        }

        let receiver = self.seen[other];
        let sender = &mut self.seen[dir];
        // Without an ACK, as if it were there and right. So with a RST whose
        // ACK is 0, as broken stacks send it.
        if !seg.has(ACK) || (seg.has(RST) && ack == 0) {
            ack = receiver.end;
            sack = receiver.end;
        }
        if seg.has(RST) && seq == 0 && self.state == TcpCtState::SynSent {
            // The answer to a SYN.
            seq = sender.end;
            end = sender.end;
        }

        let liberal = sender.flags & FLAG_BE_LIBERAL != 0
            || sysctl.tcp_be_liberal.load(Ordering::Relaxed) != 0;
        let outside = |verdict: Window| if liberal { Window::Accept } else { verdict };
        let oldest_end = sender.end.wrapping_sub(receiver.max_window).wrapping_sub(1);
        let oldest_ack = receiver
            .end
            .wrapping_sub(sender.ack_window())
            .wrapping_sub(1);
        if !before(seq, sender.max_end.wrapping_add(1)) {
            let overshot = end.wrapping_sub(sender.max_end).wrapping_add(1);
            if receiver.max_window != 0
                && after(end, oldest_end)
                && after(sack, oldest_ack)
                && overshot <= receiver.max_window
                && before(sack, receiver.end.wrapping_add(1))
            {
                // Some send a little more than the window lets them. If the
                // peer takes it, its ACK is not to look like one of data never
                // seen.
                sender.end = end;
                sender.flags |= FLAG_DATA_UNACKNOWLEDGED;
                return outside(Window::Ignore);
            }
            return outside(Window::Invalid);
        }
        if !before(sack, receiver.end.wrapping_add(1)) {
            return outside(Window::Invalid);
        }
        if (receiver.max_window != 0 && !after(end, oldest_end)) || !after(sack, oldest_ack) {
            return outside(Window::Ignore);
        }

        // RFC 7323, 2.2: the window of a SYN is never scaled.
        if !seg.has(SYN) {
            window <<= sender.scale;
        }
        let offered = window.wrapping_add(sack.wrapping_sub(ack));
        sender.max_window = sender.max_window.max(offered);
        if after(end, sender.end) {
            sender.end = end;
            sender.flags |= FLAG_DATA_UNACKNOWLEDGED;
        }
        if seg.has(ACK) && (sender.flags & FLAG_MAXACK_SET == 0 || after(ack, sender.max_ack)) {
            sender.max_ack = ack;
            sender.flags |= FLAG_MAXACK_SET;
        }

        let sender_max_end = sender.max_end;
        let receiver = &mut self.seen[other];
        if receiver.max_window != 0 && after(end, sender_max_end) {
            receiver.max_window = receiver
                .max_window
                .wrapping_add(end.wrapping_sub(sender_max_end));
        }
        let may_send = sack.wrapping_add(window);
        if after(may_send, receiver.max_end.wrapping_sub(1)) {
            // One byte into a closed window is a probe.
            receiver.max_end = may_send.wrapping_add(u32::from(window == 0));
        }
        if ack == receiver.end {
            receiver.flags &= !FLAG_DATA_UNACKNOWLEDGED;
        }

        if kind == Kind::Ack {
            let last = (
                self.last_dir,
                self.last_seq,
                self.last_ack,
                self.last_end,
                self.last_window,
            );
            if last == (dir, seq, ack, end, seg.window) {
                self.retransmits = self.retransmits.wrapping_add(1);
            } else {
                (
                    self.last_dir,
                    self.last_seq,
                    self.last_ack,
                    self.last_end,
                    self.last_window,
                ) = (dir, seq, ack, end, seg.window);
                self.retransmits = 0;
            }
        }
        Window::Accept
    }

    /// A SYN/ACK from side `dir` answers a SYN that was let through although it
    /// did not fit: both sides agree and the tracker was wrong. Go on from that
    /// SYN.
    fn resynchronize(&mut self, dir: usize) {
        self.last_flags &= !FLAG_EXP_CHALLENGE_ACK;
        self.seen[self.last_dir] = Peer {
            end: self.last_end,
            max_end: self.last_end,
            max_window: u32::from(self.last_window).max(1),
            // As `nf_conntrack_tcp_packet`, which keeps the old one.
            max_ack: self.seen[self.last_dir].max_ack,
            scale: self.last_scale,
            flags: self.last_flags,
        };
        self.seen[dir].reset();
    }

    /// `TCP_CONNTRACK_IGNORE`: `seg` may be of the real connection between the
    /// two sides, of which the tracker may be out of step. It passes, and is
    /// remembered for the answer to it. If it was wrong, that is a RST.
    fn ignore(&mut self, dir: usize, kind: Kind, seg: &Segment<'_>) {
        self.last_kind = kind;
        self.last_dir = dir;
        self.last_seq = seg.seq;
        self.last_end = seg.end;
        self.last_window = seg.window;
        if kind == Kind::Syn && dir == 0 {
            let mut peer = Peer::default();
            peer.read_options(seg);
            self.last_flags = peer.flags;
            self.last_scale = peer.scale;
            // The ACK that may come back is not that of the last FIN.
            if self.state == TcpCtState::LastAck {
                self.last_flags |= FLAG_EXP_CHALLENGE_ACK;
            }
        }
        // It may be a challenge ACK to the SYN.
        if self.state == TcpCtState::SynSent && kind == Kind::Ack && dir == 1 {
            self.last_ack = seg.ack;
        }
    }

    /// `case TCP_CONNTRACK_CLOSE` of a RST from side `dir`.
    fn reset(&self, dir: usize, seg: &Segment<'_>, flow: Seen, sysctl: &Tunables) -> Reset {
        // The ports may be in use again, and what is known is out of date.
        if self.state.is_ending() {
            return Reset::Close;
        }
        let established = self.state == TcpCtState::Established && flow.assured;
        let peer = &self.seen[1 - dir];
        // `max_ack` may be out of date when a SYN was let through.
        if peer.flags & FLAG_MAXACK_SET != 0 && self.last_kind != Kind::Syn {
            // Most likely the answer to a SYN that was let through.
            if seg.seq == 0 && !established {
                return Reset::Check;
            }
            if before(seg.seq, peer.max_ack)
                && sysctl.tcp_ignore_invalid_rst.load(Ordering::Relaxed) == 0
            {
                return Reset::Invalid;
            }
            // Right where the peer expects it, or at the end of the data that
            // just went there.
            if !established
                || seg.seq == peer.max_ack
                || (self.last_kind == Kind::Ack && self.last_dir == dir && seg.seq == self.last_end)
            {
                return Reset::Check;
            }
            return Reset::Keep;
        }
        let answers_syn = flow.seen_reply && self.last_kind == Kind::Syn;
        let answers_ack = !flow.assured && self.last_kind == Kind::Ack;
        if (answers_syn || answers_ack) && seg.ack == self.last_end {
            // It answers a SYN or an ACK that was let through, and may
            // acknowledge data that was ignored.
            return Reset::Close;
        }
        if self.state == TcpCtState::SynSent
            && self.last_kind == Kind::Ack
            && self.last_dir == 1
            && seg.seq == self.last_ack
        {
            // The answer to a challenge ACK that was let through.
            return Reset::Close;
        }
        Reset::Check
    }
}

/// What the flow's status bits say.
#[derive(Copy, Clone)]
struct Seen {
    seen_reply: bool,
    assured: bool,
}

/// `nf_conntrack_tcp_packet`: note `seg` in `flow`, whose answering side sent
/// it if `reply`.
pub(in crate::netfilter) fn packet<A: Address>(
    flow: &mut ConntrackEntry<A>,
    seg: &Segment<'_>,
    reply: bool,
    sysctl: &Tunables,
    now_ns: u64,
) -> Outcome {
    let status = Seen {
        seen_reply: flow.seen_reply,
        assured: flow.assured,
    };
    let Some(tcp) = flow.tcp.as_mut() else {
        return Outcome::Invalid;
    };
    let dir = usize::from(reply);
    let kind = seg.kind();
    let mut old = tcp.state;
    let next = TRANSITIONS[dir][kind as usize][old as usize];
    if next == IV {
        return Outcome::Invalid;
    }
    // A SYN to a connection that is over.
    let again = next == TcpCtState::SynSent as u8 && old >= TcpCtState::TimeWait;
    if again {
        let closed = (tcp.seen[0].flags | tcp.seen[1].flags) & FLAG_CLOSE_INIT != 0;
        let aborted = tcp.last_dir == dir && tcp.last_kind == Kind::Rst;
        if closed || aborted {
            return Outcome::Reopen;
        }
    }
    let mut check = true;
    let mut new = match TcpCtState::ALL.get(usize::from(next)) {
        Some(state) if !again => *state,
        // Ignored, `IG` or such a SYN. But a SYN/ACK to a SYN that was
        // ignored is the beginning of a connection.
        _ if kind == Kind::SynAck
            && tcp.last_kind == Kind::Syn
            && tcp.last_dir != dir
            && seg.ack == tcp.last_end =>
        {
            tcp.resynchronize(dir);
            old = TcpCtState::SynSent;
            TcpCtState::SynRecv
        }
        _ => {
            tcp.ignore(dir, kind, seg);
            return Outcome::Accept;
        }
    };
    match new {
        TcpCtState::TimeWait
            if old == TcpCtState::LastAck
                && kind == Kind::Ack
                && tcp.last_dir != dir
                && tcp.last_kind == Kind::Syn
                && tcp.last_flags & FLAG_EXP_CHALLENGE_ACK != 0 =>
        {
            // RFC 5961: a challenge, not the ACK of the last FIN.
            tcp.last_flags &= !FLAG_EXP_CHALLENGE_ACK;
            return Outcome::Accept;
        }
        TcpCtState::SynSent2 => tcp.last_flags |= FLAG_SIMULTANEOUS_OPEN,
        TcpCtState::SynRecv
            if reply && kind == Kind::Ack && tcp.last_flags & FLAG_SIMULTANEOUS_OPEN != 0 =>
        {
            new = TcpCtState::Established;
        }
        TcpCtState::Close if kind == Kind::Rst => match tcp.reset(dir, seg, status, sysctl) {
            Reset::Check => {}
            Reset::Keep => new = old,
            Reset::Close => check = false,
            Reset::Invalid => return Outcome::Invalid,
        },
        _ => {}
    }
    if check {
        match tcp.in_window(dir, kind, seg, sysctl) {
            Window::Accept => {}
            Window::Ignore => return Outcome::Accept,
            Window::Invalid => {
                handle_invalid(flow, dir, kind, sysctl, now_ns);
                return Outcome::Invalid;
            }
        }
    }

    // The segment is the connection's.
    tcp.last_kind = kind;
    tcp.last_dir = dir;
    tcp.state = new;
    if old != new && new == TcpCtState::FinWait {
        tcp.seen[dir].flags |= FLAG_CLOSE_INIT;
    }
    let unacknowledged = timeout_ns(&sysctl.tcp_unacknowledged);
    let retransmitted = timeout_ns(&sysctl.tcp_timeout_max_retrans);
    let max_retransmits = sysctl.tcp_max_retrans.load(Ordering::Relaxed);
    let mut idle = new.timeout(sysctl);
    let waits = (tcp.seen[0].flags | tcp.seen[1].flags) & FLAG_DATA_UNACKNOWLEDGED != 0;
    if u32::from(tcp.retransmits) >= max_retransmits && idle > retransmitted {
        idle = retransmitted;
    } else if kind == Kind::Rst {
        // Also of a connection that stays open for a challenge ACK. If none comes,
        // it is over.
        idle = TcpCtState::Close.timeout(sysctl);
    } else if waits && idle > unacknowledged {
        idle = unacknowledged;
    } else if tcp.last_window == 0 && idle > retransmitted {
        idle = retransmitted;
    }

    if !status.seen_reply {
        if kind == Kind::Rst {
            // Refused: there is no connection.
            return Outcome::Last;
        }
        if kind == Kind::Syn && old == TcpCtState::SynSent {
            // A SYN sent again does not keep the entry, or a port in use again
            // and again would hold it for ever.
            return Outcome::Accept;
        }
        if new == TcpCtState::Established {
            // Picked up in the middle, with one side seen.
            idle = idle.min(unacknowledged);
        }
    } else if matches!(old, TcpCtState::SynRecv | TcpCtState::Established)
        && new == TcpCtState::Established
    {
        flow.assured = true;
    }
    flow.refresh(idle, now_ns);
    Outcome::Accept
}

/// `nf_tcp_handle_invalid`: a FIN or RST from each side, both out of the
/// window, means that the connection has ended without the tracker, so it is
/// not kept for as long as an established one.
#[cold]
fn handle_invalid<A: Address>(
    flow: &mut ConntrackEntry<A>,
    dir: usize,
    kind: Kind,
    sysctl: &Tunables,
    now_ns: u64,
) {
    const SHORT_NS: u64 = 120 * 1_000_000_000;
    if !flow.assured || !matches!(kind, Kind::Rst | Kind::Fin) {
        return;
    }
    let Some(tcp) = flow.tcp.as_mut() else {
        return;
    };
    if tcp.last_dir != dir && matches!(tcp.last_kind, Kind::Rst | Kind::Fin) {
        let left = flow.expires_at_ns.saturating_sub(now_ns);
        let unacknowledged = timeout_ns(&sysctl.tcp_unacknowledged);
        if left >= SHORT_NS && left > unacknowledged {
            flow.expires_at_ns = now_ns + unacknowledged;
        }
    } else {
        tcp.last_kind = kind;
        tcp.last_dir = dir;
    }
}
