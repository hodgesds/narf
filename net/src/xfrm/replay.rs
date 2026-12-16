// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2010 secunet Security Networks AG
// Copyright (C) 2010 Steffen Klassert <steffen.klassert@secunet.com>
// Linux sources for portions of this file:
// - net/xfrm/xfrm_replay.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_replay.c
//   Original authors: secunet Security Networks AG, Steffen Klassert
// Modified for NARF. Attribution updated 2026-12-15.
// License texts are in the repository LICENSES directory.

//! Anti-replay (RFC 4303 §3.4.3, Appendix A) and outbound sequence
//! numbering, in Linux's three modes (`enum xfrm_replay_mode`):
//!
//! - legacy: `struct xfrm_replay_state`, a 32-bit window;
//! - bmp: `struct xfrm_replay_state_esn` without ESN, a window of up to
//!   4096 bits kept as Linux's circular bitmap (so GETAE/NEWAE carry the
//!   same `bmp[]` words a Linux peer would);
//! - esn: the same with 64-bit extended sequence numbers.

use alloc::vec::Vec;

use super::uapi::{ReplayState, ReplayStateEsn};

/// `enum xfrm_replay_mode`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    Legacy,
    Bmp,
    Esn,
}

/// Why a sequence number was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// Outside the window (`stats.replay_window`).
    Window,
    /// Already seen (`stats.replay`).
    Replayed,
    /// Sequence number 0, or the ESN high half does not match (counted
    /// against the window as Linux does for the recheck).
    Invalid,
}

/// The replay state of one SA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replay {
    pub mode: Mode,
    /// Legacy: `props.replay_window` (≤ 32) and `x->replay`.
    pub legacy_window: u32,
    pub legacy: ReplayState,
    /// Bmp / ESN: `x->replay_esn`.
    pub esn: ReplayStateEsn,
    /// `XFRM_SA_XFLAG_OSEQ_MAY_WRAP`.
    pub oseq_may_wrap: bool,
}

impl Replay {
    /// `xfrm_init_replay`: ESN state when the SA has one, legacy
    /// otherwise.
    pub fn new(legacy_window: u8, esn: Option<ReplayStateEsn>, esn_flag: bool) -> Self {
        let mode = match (&esn, esn_flag) {
            (Some(_), true) => Mode::Esn,
            (Some(_), false) => Mode::Bmp,
            (None, _) => Mode::Legacy,
        };
        Self {
            mode,
            legacy_window: u32::from(legacy_window).min(32),
            legacy: ReplayState::default(),
            esn: esn.unwrap_or_default(),
            oseq_may_wrap: false,
        }
    }

    /// The window size in force.
    pub fn window(&self) -> u32 {
        match self.mode {
            Mode::Legacy => self.legacy_window,
            _ => self.esn.replay_window,
        }
    }

    /// The highest sequence number received (low 32 bits).
    pub fn seq(&self) -> u32 {
        match self.mode {
            Mode::Legacy => self.legacy.seq,
            _ => self.esn.seq,
        }
    }

    /// `xfrm_replay_seqhi`: the high half RFC 4303 Appendix A infers for
    /// a received low half (0 without ESN).
    pub fn seqhi(&self, seq: u32) -> u32 {
        if self.mode != Mode::Esn {
            return 0;
        }
        let r = &self.esn;
        let bottom = r.seq.wrapping_sub(r.replay_window).wrapping_add(1);
        let mut hi = r.seq_hi;
        if r.seq >= r.replay_window.wrapping_sub(1) {
            if seq < bottom {
                hi = hi.wrapping_add(1);
            }
        } else if seq >= bottom {
            hi = hi.wrapping_sub(1);
        }
        hi
    }

    /// `xfrm_replay_overflow*`: the next outbound sequence number as
    /// `(hi, lo)`, or `None` when the counter would cycle (`-EOVERFLOW`;
    /// the SA must be rekeyed).
    pub fn next_output(&mut self) -> Option<(u32, u32)> {
        match self.mode {
            Mode::Legacy => {
                let next = self.legacy.oseq.wrapping_add(1);
                if next == 0 && !self.oseq_may_wrap {
                    return None;
                }
                self.legacy.oseq = next;
                Some((0, next))
            }
            Mode::Bmp => {
                let next = self.esn.oseq.wrapping_add(1);
                if next == 0 && !self.oseq_may_wrap {
                    return None;
                }
                self.esn.oseq = next;
                Some((0, next))
            }
            Mode::Esn => {
                let r = &mut self.esn;
                r.oseq = r.oseq.wrapping_add(1);
                if r.oseq == 0 {
                    r.oseq_hi = r.oseq_hi.wrapping_add(1);
                    if r.oseq_hi == 0 {
                        r.oseq = r.oseq.wrapping_sub(1);
                        r.oseq_hi = r.oseq_hi.wrapping_sub(1);
                        return None;
                    }
                }
                Some((r.oseq_hi, r.oseq))
            }
        }
    }

    fn bitnr(&self, diff: u32) -> (usize, u32) {
        let w = self.esn.replay_window;
        let pos = self.esn.seq.wrapping_sub(1) % w;
        let bitnr = if pos >= diff {
            (pos - diff) % w
        } else {
            w - (diff - pos)
        };
        ((bitnr >> 5) as usize, bitnr & 0x1f)
    }

    /// `xfrm_replay_check*` (before the ICV check).
    pub fn check(&self, seq: u32) -> Result<(), ReplayError> {
        match self.mode {
            Mode::Legacy => {
                if self.legacy_window == 0 {
                    return Ok(());
                }
                if seq == 0 {
                    return Err(ReplayError::Invalid);
                }
                if seq > self.legacy.seq {
                    return Ok(());
                }
                let diff = self.legacy.seq - seq;
                if diff >= self.legacy_window {
                    return Err(ReplayError::Window);
                }
                if self.legacy.bitmap & (1u32 << diff) != 0 {
                    return Err(ReplayError::Replayed);
                }
                Ok(())
            }
            Mode::Bmp => {
                let r = &self.esn;
                if r.replay_window == 0 {
                    return Ok(());
                }
                if seq == 0 {
                    return Err(ReplayError::Invalid);
                }
                if seq > r.seq {
                    return Ok(());
                }
                let diff = r.seq - seq;
                if diff >= r.replay_window {
                    return Err(ReplayError::Window);
                }
                let (nr, bit) = self.bitnr(diff);
                if r.bmp.get(nr).is_some_and(|w| w & (1 << bit) != 0) {
                    return Err(ReplayError::Replayed);
                }
                Ok(())
            }
            Mode::Esn => {
                let r = &self.esn;
                let wsize = r.replay_window;
                if wsize == 0 {
                    return Ok(());
                }
                let top = r.seq;
                let bottom = top.wrapping_sub(wsize).wrapping_add(1);
                if seq == 0 && r.seq_hi == 0 && r.seq < wsize - 1 {
                    return Err(ReplayError::Invalid);
                }
                let mut diff = top.wrapping_sub(seq);
                if top >= wsize - 1 {
                    if seq > top || seq < bottom {
                        return Ok(());
                    }
                } else {
                    if seq > top && seq < bottom {
                        return Ok(());
                    }
                    if seq >= bottom {
                        diff = (!seq).wrapping_add(top).wrapping_add(1);
                    }
                }
                if diff >= wsize {
                    return Err(ReplayError::Window);
                }
                let (nr, bit) = self.bitnr(diff);
                if r.bmp.get(nr).is_some_and(|w| w & (1 << bit) != 0) {
                    return Err(ReplayError::Replayed);
                }
                Ok(())
            }
        }
    }

    /// `xfrm_replay_recheck`: after the ICV verified, under the state
    /// lock; for ESN the high half the ICV was computed with must still
    /// be the one inferred.
    pub fn recheck(&self, seq: u32, seq_hi: u32) -> Result<(), ReplayError> {
        if self.mode == Mode::Esn && seq_hi != self.seqhi(seq) {
            return Err(ReplayError::Window);
        }
        self.check(seq)
    }

    /// `xfrm_replay_advance*`: record a verified sequence number.
    pub fn advance(&mut self, seq: u32) {
        match self.mode {
            Mode::Legacy => {
                if self.legacy_window == 0 {
                    return;
                }
                if seq > self.legacy.seq {
                    let diff = seq - self.legacy.seq;
                    self.legacy.bitmap = if diff < self.legacy_window {
                        (self.legacy.bitmap << diff) | 1
                    } else {
                        1
                    };
                    self.legacy.seq = seq;
                } else {
                    let diff = self.legacy.seq - seq;
                    self.legacy.bitmap |= 1u32 << diff;
                }
            }
            Mode::Bmp | Mode::Esn => {
                let w = self.esn.replay_window;
                if w == 0 {
                    return;
                }
                let pos = self.esn.seq.wrapping_sub(1) % w;
                let (newer, diff, wrap) = if self.mode == Mode::Esn {
                    let hi = self.seqhi(seq);
                    let wrap = hi.wrapping_sub(self.esn.seq_hi) as i32;
                    if (wrap == 0 && seq > self.esn.seq) || wrap > 0 {
                        let diff = if wrap == 0 {
                            seq - self.esn.seq
                        } else {
                            (!self.esn.seq).wrapping_add(seq).wrapping_add(1)
                        };
                        (true, diff, wrap > 0)
                    } else {
                        (false, self.esn.seq.wrapping_sub(seq), false)
                    }
                } else if seq > self.esn.seq {
                    (true, seq - self.esn.seq, false)
                } else {
                    (false, self.esn.seq - seq, false)
                };
                let bitnr = if newer {
                    if diff < w {
                        for i in 1..diff {
                            let b = (pos + i) % w;
                            if let Some(word) = self.esn.bmp.get_mut((b >> 5) as usize) {
                                *word &= !(1u32 << (b & 0x1f));
                            }
                        }
                    } else {
                        let nr = ((w - 1) >> 5) as usize;
                        for word in self.esn.bmp.iter_mut().take(nr + 1) {
                            *word = 0;
                        }
                    }
                    let b = (pos.wrapping_add(diff)) % w;
                    self.esn.seq = seq;
                    if wrap {
                        self.esn.seq_hi = self.esn.seq_hi.wrapping_add(1);
                    }
                    b
                } else if pos >= diff {
                    (pos - diff) % w
                } else {
                    w - (diff - pos)
                };
                if let Some(word) = self.esn.bmp.get_mut((bitnr >> 5) as usize) {
                    *word |= 1u32 << (bitnr & 0x1f);
                }
            }
        }
    }

    /// The legacy state as GETAE / dumps report it.
    pub fn legacy_state(&self) -> ReplayState {
        self.legacy
    }

    /// `XFRMA_REPLAY_ESN_VAL` contents (Bmp / ESN modes).
    pub fn esn_state(&self) -> Option<ReplayStateEsn> {
        (self.mode != Mode::Legacy).then(|| self.esn.clone())
    }

    /// `xfrm_update_ae_params`: install replay values from NEWSA /
    /// NEWAE (`XFRMA_REPLAY_VAL` / `XFRMA_REPLAY_ESN_VAL`). A bitmap of
    /// a different size than the SA's is refused by the caller.
    pub fn set_legacy(&mut self, r: ReplayState) {
        self.legacy = r;
    }

    pub fn set_esn(&mut self, r: &ReplayStateEsn) {
        let bmp: Vec<u32> = (0..self.esn.bmp.len())
            .map(|i| r.bmp.get(i).copied().unwrap_or(0))
            .collect();
        self.esn.oseq = r.oseq;
        self.esn.seq = r.seq;
        self.esn.oseq_hi = r.oseq_hi;
        self.esn.seq_hi = r.seq_hi;
        self.esn.replay_window = r.replay_window;
        self.esn.bmp = bmp;
    }

    /// The outbound counter as a 64-bit number (for IV generation).
    pub fn oseq64(&self) -> u64 {
        match self.mode {
            Mode::Legacy => u64::from(self.legacy.oseq),
            Mode::Bmp => u64::from(self.esn.oseq),
            Mode::Esn => (u64::from(self.esn.oseq_hi) << 32) | u64::from(self.esn.oseq),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esn(window: u32, esn_flag: bool) -> Replay {
        let words = window.div_ceil(32);
        Replay::new(
            0,
            Some(ReplayStateEsn {
                bmp_len: words,
                replay_window: window,
                bmp: alloc::vec![0; words as usize],
                ..Default::default()
            }),
            esn_flag,
        )
    }

    #[test]
    fn legacy_window() {
        let mut r = Replay::new(32, None, false);
        assert_eq!(r.check(0), Err(ReplayError::Invalid));
        for s in [1, 2, 5, 3] {
            assert_eq!(r.check(s), Ok(()));
            r.advance(s);
        }
        assert_eq!(r.check(3), Err(ReplayError::Replayed));
        assert_eq!(r.check(4), Ok(()));
        r.advance(100);
        assert_eq!(r.check(68), Err(ReplayError::Window));
        assert_eq!(r.check(69), Ok(()));
        assert_eq!(r.check(100), Err(ReplayError::Replayed));
    }

    #[test]
    fn bmp_window_128() {
        let mut r = esn(128, false);
        for s in 1..=200u32 {
            if s % 3 == 0 {
                continue;
            }
            assert_eq!(r.check(s), Ok(()), "seq {s}");
            r.advance(s);
        }
        assert_eq!(r.check(198), Ok(()));
        assert_eq!(r.check(199), Err(ReplayError::Replayed));
        assert_eq!(r.check(72), Err(ReplayError::Replayed));
        assert_eq!(r.check(73), Err(ReplayError::Window));
        assert_eq!(r.check(75), Ok(()));
    }

    #[test]
    fn esn_rollover() {
        let mut r = esn(64, true);
        r.esn.seq = 0xffff_fff0;
        r.esn.seq_hi = 0;
        // Low half wrapped: the inferred high half is 1.
        assert_eq!(r.seqhi(5), 1);
        assert_eq!(r.check(5), Ok(()));
        r.advance(5);
        assert_eq!((r.esn.seq_hi, r.esn.seq), (1, 5));
        // A late packet from the previous subspace is still in window.
        assert_eq!(r.seqhi(0xffff_fff8), 0);
        assert_eq!(r.check(0xffff_fff8), Ok(()));
        r.advance(0xffff_fff8);
        assert_eq!(r.check(0xffff_fff8), Err(ReplayError::Replayed));
        // Output: the counter carries into the high half.
        r.esn.oseq = u32::MAX;
        assert_eq!(r.next_output(), Some((1, 0)));
        assert_eq!(r.next_output(), Some((1, 1)));
    }

    #[test]
    fn legacy_output_overflow() {
        let mut r = Replay::new(0, None, false);
        r.legacy.oseq = u32::MAX - 1;
        assert_eq!(r.next_output(), Some((0, u32::MAX)));
        assert_eq!(r.next_output(), None);
        r.oseq_may_wrap = true;
        assert_eq!(r.next_output(), Some((0, 0)));
    }
}
