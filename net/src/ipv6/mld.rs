// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The messages of Multicast Listener Discovery, version 1 (RFC 2710) and 2 (RFC 3810),
//! as `include/net/mld.h` and `add_grhead`, net/ipv6/mcast.c of v6.17, have them. What
//! they are sent for is [`super::mcast`]'s.

use alloc::vec::Vec;

/// `ICMPV6_MGM_QUERY`, `ICMPV6_MGM_REPORT`, `ICMPV6_MGM_REDUCTION`,
/// `ICMPV6_MLD2_REPORT`.
pub const QUERY: u8 = 130;
pub const REPORT_V1: u8 = 131;
pub const DONE_V1: u8 = 132;
pub const REPORT_V2: u8 = 143;

/// `ipv6_is_mld`: whether `kind` is that of one of these messages.
pub(crate) fn is_mld(kind: u8) -> bool {
    matches!(kind, QUERY | REPORT_V1 | DONE_V1 | REPORT_V2)
}

/// `MLD_V1_QUERY_LEN`: every message of version 1 is that long, and a query that is of
/// that version alone.
pub(super) const V1_LEN: usize = 24;
/// `MLD_V2_QUERY_LEN_MIN`.
pub(super) const V2_QUERY_LEN: usize = 28;

/// ff02::16, where all that know version 2 listen.
pub(super) const V2_ROUTERS: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16];

/// The type of a record of a report (`MLD2_*`, RFC 3810 §5.2.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Kind {
    IsInclude = 1,
    IsExclude = 2,
    ToInclude = 3,
    ToExclude = 4,
    AllowNew = 5,
    BlockOld = 6,
}

/// `igmp6_send`: a message of version 1, a report or a done, about `group`.
pub(super) fn v1_message(kind: u8, group: &[u8; 16]) -> Vec<u8> {
    let mut message = alloc::vec![0; V1_LEN];
    message[0] = kind;
    message[8..].copy_from_slice(group);
    message
}

/// `struct mld_msg`, `struct mld2_query`: at least [`V1_LEN`] bytes, those behind them
/// where version 2 is asked for.
#[derive(Clone, Copy, Debug)]
pub(super) struct Query<'a>(pub(super) &'a [u8]);

impl<'a> Query<'a> {
    pub(super) fn group(&self) -> [u8; 16] {
        let mut group = [0; 16];
        group.copy_from_slice(&self.0[8..V1_LEN]);
        group
    }

    /// The Maximum Response Delay of version 1 in milliseconds, which is the code of
    /// version 2.
    pub(super) fn max_delay_ms(&self) -> u64 {
        u64::from(u16::from_be_bytes([self.0[4], self.0[5]]))
    }

    /// `mldv2_mrc`: what the Maximum Response Code of version 2 says, in milliseconds.
    pub(super) fn v2_max_delay_ms(&self) -> u64 {
        match self.max_delay_ms() {
            ms @ 0..0x8000 => ms,
            code => ((code & 0xfff) | 0x1000) << (((code >> 12) & 7) + 3),
        }
    }

    /// The Querier's Robustness Variable, 0 where it is too large for the field.
    pub(super) fn robustness(&self) -> u8 {
        self.0[24] & 7
    }

    /// `mld_update_qi`: the Querier's Query Interval in seconds.
    pub(super) fn interval_s(&self) -> u64 {
        match u64::from(self.0[25]) {
            s @ 0..128 => s,
            code => ((code & 0xf) | 0x10) << (((code >> 4) & 7) + 3),
        }
    }

    /// How many sources the query says that it is about.
    pub(super) fn sources_said(&self) -> usize {
        usize::from(u16::from_be_bytes([self.0[26], self.0[27]]))
    }

    /// The sources, `None` where the query is too short for them.
    pub(super) fn sources(&self) -> Option<impl Iterator<Item = [u8; 16]> + 'a> {
        let sources = self.0[V2_QUERY_LEN..].get(..self.sources_said() * 16)?;
        Some(sources.chunks_exact(16).map(|source| {
            let mut addr = [0; 16];
            addr.copy_from_slice(source);
            addr
        }))
    }
}

/// Reports of version 2 in the making: as many as the records need, none longer than the
/// device takes.
#[derive(Debug)]
pub(crate) struct Reports {
    /// The longest packet, from the IPv6 header on.
    longest: usize,
    /// The one that records are added to, from its ICMPv6 header on.
    open: Option<Vec<u8>>,
    full: Vec<Vec<u8>>,
}

impl Reports {
    /// A record without its sources (`struct mld2_grec`).
    pub(super) const RECORD: usize = 20;
    /// The IPv6 header, and the one with the Router Alert option.
    const IN_FRONT: usize = 40 + 8;

    /// `mld_newpack`: as long as the device takes them, and no longer than what fits into
    /// one page with its `skb_shared_info` and a link-layer header.
    pub(crate) fn new(mtu: u32) -> Self {
        Self {
            longest: (mtu as usize).min(3760),
            open: None,
            full: Vec::new(),
        }
    }

    /// `AVAILABLE`: the bytes that the open one has room for, none where there is none.
    pub(super) fn room(&self) -> usize {
        self.open.as_ref().map_or(0, |message| {
            self.longest.saturating_sub(Self::IN_FRONT + message.len())
        })
    }

    pub(super) fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// The open one takes no more records.
    pub(super) fn close(&mut self) {
        self.full.extend(self.open.take());
    }

    /// `add_grhead`: begin a record. Returns its place in the open report.
    pub(super) fn begin(&mut self, kind: Kind, group: &[u8; 16]) -> usize {
        let new = || alloc::vec![REPORT_V2, 0, 0, 0, 0, 0, 0, 0];
        let message = self.open.get_or_insert_with(new);
        let at = message.len();
        message.extend_from_slice(&[kind as u8, 0, 0, 0]);
        message.extend_from_slice(group);
        count_one_more(message, 6);
        at
    }

    /// Add a source to the record at `at`, which is the last one.
    pub(super) fn add_source(&mut self, at: usize, source: &[u8; 16]) {
        if let Some(message) = &mut self.open {
            message.extend_from_slice(source);
            count_one_more(message, at + 2);
        }
    }

    /// Those that are full, which are to be sent.
    pub(super) fn take_full(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.full)
    }
}

fn count_one_more(message: &mut [u8], at: usize) {
    let n = u16::from_be_bytes([message[at], message[at + 1]]);
    message[at..at + 2].copy_from_slice(&n.wrapping_add(1).to_be_bytes());
}
