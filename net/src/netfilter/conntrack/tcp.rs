// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The TCP tracker: `net/netfilter/nf_conntrack_proto_tcp.c`.
//!
//! A tracked connection is seen from the middle. A segment moves it through
//! [`TRANSITIONS`], by the side that sent it and by its flags. One that has no
//! place in the connection's state is invalid: it changes nothing and does not
//! keep the connection alive.

use narf_lib::sysctl::conntrack::{timeout_ns, Tunables};

use super::{ConntrackEntry, Outcome};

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
/// The state is that of the connection as it looks from the middle: what passed
/// here may not have arrived.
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

/// A TCP segment, or the several that GRO or GSO made one packet of.
#[derive(Copy, Clone, Debug)]
pub(in crate::netfilter) struct Segment {
    ack: u32,
    flags: u8,
    /// `segment_seq_plus_len`: the sequence number after the segment.
    end: u32,
}

impl Segment {
    /// The segment that `body` is, all of the datagram after the IP header.
    /// `None` when the header is cut short or its flags do not go together
    /// (`tcp_error`, but for the checksum).
    pub(in crate::netfilter) fn parse(body: &[u8]) -> Option<Self> {
        let header = usize::from(*body.get(12)? >> 4) * 4;
        if header < 20 || body.len() < header {
            return None;
        }
        let word =
            |at: usize| u32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
        let (seq, flags) = (word(4), body[13]);
        if !flags_are_valid(flags) {
            return None;
        }
        let control = u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
        Some(Self {
            ack: word(8),
            flags,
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

/// The side sent its FIN first.
const FLAG_CLOSE_INIT: u8 = 0x04;
/// The answer to a SYN that was let through may be a challenge ACK (RFC 5961).
const FLAG_EXP_CHALLENGE_ACK: u8 = 0x40;
const FLAG_SIMULTANEOUS_OPEN: u8 = 0x80;

/// `struct ip_ct_tcp`.
#[derive(Copy, Clone, Debug)]
pub struct TcpTrack {
    /// `FLAG_*` of the side that opened the connection, and of the one that
    /// answers.
    flags: [u8; 2],
    pub state: TcpCtState,
    // The last segment: of which direction and kind, and where it ended.
    last_dir: usize,
    last_kind: Kind,
    last_end: u32,
    last_flags: u8,
}

impl TcpTrack {
    /// `tcp_new`: a connection that begins with `seg`, a SYN or, when `loose`,
    /// an ACK in the middle of it.
    pub(in crate::netfilter) fn new(seg: &Segment, loose: bool) -> Option<Self> {
        let next = TRANSITIONS[0][seg.kind() as usize][TcpCtState::None as usize];
        let picked_up = next == TcpCtState::Established as u8 && loose;
        (next == TcpCtState::SynSent as u8 || picked_up).then_some(Self {
            flags: [0; 2],
            state: TcpCtState::None,
            last_dir: 0,
            last_kind: Kind::None,
            last_end: 0,
            last_flags: 0,
        })
    }

    /// A SYN/ACK answers a SYN that was let through although it did not fit: both
    /// sides agree and the tracker was wrong. Go on from that SYN.
    fn resynchronize(&mut self) {
        self.last_flags &= !FLAG_EXP_CHALLENGE_ACK;
        self.flags = [0; 2];
    }

    /// `TCP_CONNTRACK_IGNORE`: `seg` may be of the real connection between the
    /// two sides, of which the tracker may be out of step. It passes, and is
    /// remembered for the answer to it. If it was wrong, that is a RST.
    fn ignore(&mut self, dir: usize, kind: Kind, seg: &Segment) {
        self.last_kind = kind;
        self.last_dir = dir;
        self.last_end = seg.end;
        if kind == Kind::Syn && dir == 0 {
            // The ACK that may come back is not that of the last FIN.
            self.last_flags = if self.state == TcpCtState::LastAck {
                FLAG_EXP_CHALLENGE_ACK
            } else {
                0
            };
        }
    }
}

/// `nf_conntrack_tcp_packet`: note `seg` in `flow`, whose answering side sent
/// it if `reply`.
pub(in crate::netfilter) fn packet(
    flow: &mut ConntrackEntry,
    seg: &Segment,
    reply: bool,
    sysctl: &Tunables,
    now_ns: u64,
) -> Outcome {
    let seen_reply = flow.seen_reply;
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
        let closed = (tcp.flags[0] | tcp.flags[1]) & FLAG_CLOSE_INIT != 0;
        let aborted = tcp.last_dir == dir && tcp.last_kind == Kind::Rst;
        if closed || aborted {
            return Outcome::Reopen;
        }
    }
    let mut new = match TcpCtState::ALL.get(usize::from(next)) {
        Some(state) if !again => *state,
        // Ignored, `IG` or such a SYN. But a SYN/ACK to a SYN that was
        // ignored is the beginning of a connection.
        _ if kind == Kind::SynAck
            && tcp.last_kind == Kind::Syn
            && tcp.last_dir != dir
            && seg.ack == tcp.last_end =>
        {
            tcp.resynchronize();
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
        _ => {}
    }

    // The segment is the connection's.
    tcp.last_kind = kind;
    tcp.last_dir = dir;
    tcp.last_end = seg.end;
    tcp.state = new;
    if old != new && new == TcpCtState::FinWait {
        tcp.flags[dir] |= FLAG_CLOSE_INIT;
    }
    let mut idle = new.timeout(sysctl);
    if !seen_reply {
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
            idle = idle.min(timeout_ns(&sysctl.tcp_unacknowledged));
        }
    } else if matches!(old, TcpCtState::SynRecv | TcpCtState::Established)
        && new == TcpCtState::Established
    {
        flow.assured = true;
    }
    flow.refresh(idle, now_ns);
    Outcome::Accept
}
