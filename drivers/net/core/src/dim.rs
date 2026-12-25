// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2016, Mellanox Technologies. All rights reserved.
// Copyright (c) 2017-2018, Broadcom Limited. All rights reserved.
// Linux sources for this file (GPL-2.0 OR Linux-OpenIB):
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/lib/dim/dim.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/lib/dim/net_dim.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/include/linux/dim.h
// Modified 2026-12-24: rewritten in Rust for NARF; a new profile is returned
// to the caller instead of handed to a work item.
// Linux kernel credits: see LICENSES.md.

//! Dynamic interrupt moderation: climbs towards the interrupt delay with the
//! best throughput, then packet rate, then fewest interrupts, by trying the
//! neighbour of the current one and comparing.

/// `DIM_NEVENTS`: interrupts in one measurement.
const EVENTS: u16 = 64;
/// `NET_DIM_RX_EQE_PROFILES`, in microseconds: the delays to choose from
/// when the delay counts from the event.
pub const RX_USECS: [u16; 5] = [1, 8, 64, 128, 256];
/// `NET_DIM_DEF_PROFILE_EQE`.
const DEFAULT_PROFILE: usize = 1;

/// `struct dim_sample`: running totals at one moment.
#[derive(Copy, Clone, Debug, Default)]
pub struct Sample {
    pub time_ns: u64,
    pub packets: u32,
    pub bytes: u32,
    pub events: u16,
}

/// `struct dim_stats`: rates per millisecond.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Rates {
    packets: u32,
    bytes: u32,
    events: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Tune {
    ParkedOnTop,
    ParkedTired,
    Right,
    Left,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Change {
    Worse,
    Same,
    Better,
}

/// `struct dim` for receive interrupts.
#[derive(Copy, Clone, Debug)]
pub struct Dim {
    start: Option<Sample>,
    previous: Rates,
    profile: usize,
    tune: Tune,
    right: u8,
    left: u8,
    tired: u8,
}

impl Default for Dim {
    fn default() -> Self {
        Self {
            start: None,
            previous: Rates::default(),
            profile: DEFAULT_PROFILE,
            tune: Tune::ParkedOnTop,
            right: 0,
            left: 0,
            tired: 0,
        }
    }
}

impl Rates {
    /// `dim_calc_stats`.
    fn between(start: &Sample, end: &Sample) -> Option<Self> {
        let us = end.time_ns.saturating_sub(start.time_ns) / 1000;
        if us == 0 {
            return None;
        }
        let rate = |n: u32| (u64::from(n) * 1000).div_ceil(us).min(u64::from(u32::MAX)) as u32;
        Some(Self {
            packets: rate(end.packets.wrapping_sub(start.packets)),
            bytes: rate(end.bytes.wrapping_sub(start.bytes)),
            events: rate(u32::from(EVENTS)),
        })
    }

    /// `net_dim_stats_compare`.
    fn compare(&self, prev: &Self) -> Change {
        let differ = |a: u32, b: u32| b != 0 && 100 * u64::from(a.abs_diff(b)) / u64::from(b) > 10;
        let pick = |better| {
            if better {
                Change::Better
            } else {
                Change::Worse
            }
        };
        for (cur, old) in [(self.bytes, prev.bytes), (self.packets, prev.packets)] {
            if old == 0 {
                return if cur != 0 {
                    Change::Better
                } else {
                    Change::Same
                };
            }
            if differ(cur, old) {
                return pick(cur > old);
            }
        }
        if differ(self.events, prev.events) {
            return pick(self.events < prev.events);
        }
        Change::Same
    }
}

impl Dim {
    /// The delay in use, in microseconds.
    pub fn usecs(&self) -> u16 {
        RX_USECS[self.profile]
    }

    /// `net_dim`: the totals after an interrupt. Returns the new delay when
    /// it changes.
    pub fn sample(&mut self, end: Sample) -> Option<u16> {
        if let Some(start) = self.start {
            if end.events.wrapping_sub(start.events) < EVENTS {
                return None;
            }
            let rates = Rates::between(&start, &end)?;
            if self.decide(rates) {
                // The next measurement starts under the new delay.
                self.start = None;
                return Some(self.usecs());
            }
        }
        self.start = Some(end);
        None
    }

    /// `net_dim_decision`: whether the profile changed.
    fn decide(&mut self, now: Rates) -> bool {
        let (tune, profile) = (self.tune, self.profile);
        match self.tune {
            Tune::ParkedOnTop => {
                if now.compare(&self.previous) != Change::Same {
                    self.leave_parking();
                }
            }
            Tune::ParkedTired => {
                self.tired = self.tired.saturating_sub(1);
                if self.tired == 0 {
                    self.leave_parking();
                }
            }
            Tune::Right | Tune::Left => {
                if now.compare(&self.previous) != Change::Better {
                    self.turn();
                }
                if self.on_top() {
                    self.park_on_top();
                } else if usize::from(self.tired) == RX_USECS.len() * 2 {
                    (self.right, self.left) = (0, 0);
                    self.tune = Tune::ParkedTired;
                } else if !self.step() {
                    self.park_on_top();
                }
            }
        }
        if tune != Tune::ParkedOnTop || self.tune != Tune::ParkedOnTop {
            self.previous = now;
        }
        self.profile != profile
    }

    /// `net_dim_step`: false at the end of the table.
    fn step(&mut self) -> bool {
        match self.tune {
            Tune::Right if self.profile + 1 == RX_USECS.len() => return false,
            Tune::Left if self.profile == 0 => return false,
            Tune::Right => {
                self.profile += 1;
                self.right += 1;
            }
            Tune::Left => {
                self.profile -= 1;
                self.left += 1;
            }
            Tune::ParkedOnTop | Tune::ParkedTired => {}
        }
        self.tired += 1;
        true
    }

    fn leave_parking(&mut self) {
        self.tune = if self.profile == 0 {
            Tune::Right
        } else {
            Tune::Left
        };
        self.step();
    }

    /// `dim_on_top`: one step back after two or more forward.
    fn on_top(&self) -> bool {
        match self.tune {
            Tune::ParkedOnTop | Tune::ParkedTired => true,
            Tune::Right => self.left > 1 && self.right == 1,
            Tune::Left => self.right > 1 && self.left == 1,
        }
    }

    fn turn(&mut self) {
        match self.tune {
            Tune::Right => {
                self.tune = Tune::Left;
                self.left = 0;
            }
            Tune::Left => {
                self.tune = Tune::Right;
                self.right = 0;
            }
            Tune::ParkedOnTop | Tune::ParkedTired => {}
        }
    }

    fn park_on_top(&mut self) {
        (self.right, self.left, self.tired) = (0, 0, 0);
        self.tune = Tune::ParkedOnTop;
    }
}
