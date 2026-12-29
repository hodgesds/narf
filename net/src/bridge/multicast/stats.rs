// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How many messages about groups went through the bridge device or a port:
//! `struct br_mcast_stats` of v7.4, which `ip link xstats type bridge` shows.

use alloc::vec::Vec;

/// The kinds of IGMP come first, then those of Multicast Listener Discovery.
const IGMP_KINDS: usize = 7;
const KINDS: usize = 12;

/// A kind of message, by its place in `struct br_mcast_stats`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Kind(u8);

impl Kind {
    /// The kind of a message of `len` bytes that begins with `body`.
    pub(super) fn of(is_v6: bool, body: &[u8]) -> Option<Self> {
        let at = match (is_v6, *body.first()?) {
            (false, 0x11) if body.len() != 8 => 2,
            (false, 0x11) if body.get(1) == Some(&0) => 0,
            (false, 0x11) => 1,
            (false, 0x17) => 3,
            (false, 0x12) => 4,
            (false, 0x16) => 5,
            (false, 0x22) => 6,
            (true, 130) if body.len() == 24 => 7,
            (true, 130) => 8,
            (true, 132) => 9,
            (true, 131) => 10,
            (true, 143) => 11,
            _ => return None,
        };
        Some(Self(at))
    }
}

/// `BR_MCAST_DIR_*`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Way {
    Received = 0,
    Sent = 1,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Counts {
    kinds: [[u64; 2]; KINDS],
    /// `igmp_parse_errors`, `mld_parse_errors`.
    errors: [u64; 2],
}

impl Counts {
    pub(super) fn add(&mut self, kind: Kind, way: Way) {
        self.kinds[usize::from(kind.0)][way as usize] += 1;
    }

    pub(super) fn add_error(&mut self, family: usize) {
        self.errors[family] += 1;
    }

    /// `struct br_mcast_stats`. Nothing counts its `mcast_bytes` and `mcast_packets`.
    pub(super) fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(240);
        let (igmp, mld) = self.kinds.split_at(IGMP_KINDS);
        for (kinds, errors) in [(igmp, self.errors[0]), (mld, self.errors[1])] {
            let counts = kinds.iter().flatten().chain(core::iter::once(&errors));
            for count in counts {
                out.extend_from_slice(&count.to_ne_bytes());
            }
        }
        out.resize(240, 0);
        out
    }
}
