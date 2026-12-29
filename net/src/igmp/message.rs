// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The messages of the Internet Group Management Protocol, versions 1 (RFC 1112), 2
//! (RFC 2236) and 3 (RFC 3376), as `include/uapi/linux/igmp.h` and `include/linux/igmp.h` of
//! v7.4 have them.

use alloc::vec::Vec;

use super::{Addr, MS};
use crate::ipv6::mld::Address;

/// `IGMP_HOST_MEMBERSHIP_QUERY`, `IGMP_HOST_MEMBERSHIP_REPORT`,
/// `IGMPV2_HOST_MEMBERSHIP_REPORT`, `IGMP_HOST_LEAVE_MESSAGE`,
/// `IGMPV3_HOST_MEMBERSHIP_REPORT`.
pub(super) const QUERY: u8 = 0x11;
pub(super) const REPORT_V1: u8 = 0x12;
pub(super) const REPORT_V2: u8 = 0x16;
pub(super) const LEAVE: u8 = 0x17;
pub(super) const REPORT_V3: u8 = 0x22;

/// `sizeof(struct igmphdr)`: every message of versions 1 and 2 is that long, and a query that
/// is of one of them.
pub(super) const OLD_LEN: usize = 8;
/// `sizeof(struct igmpv3_query)`.
pub(super) const V3_QUERY_LEN: usize = 12;

/// `IGMPV3_ALL_MCR`: 224.0.0.22, where all routers that know version 3 listen.
pub(super) const V3_ROUTERS: Addr = [224, 0, 0, 22];

impl Address for Addr {
    const REPORT: u8 = REPORT_V3;
    /// The header has the option.
    const IN_FRONT: usize = 20 + 4;
    /// `IP_MAX_MTU`.
    const LONGEST: usize = 0xffff;
    const TELLS_OF_NONE: bool = false;
}

/// `igmp_send_report`: a message of version 1 or 2 about `group`, without its checksum.
pub(super) fn old(kind: u8, group: &Addr) -> Vec<u8> {
    let mut message = alloc::vec![kind, 0, 0, 0];
    message.extend_from_slice(group);
    message
}

/// `struct igmphdr`, `struct igmpv3_query`: at least [`OLD_LEN`] bytes, and
/// [`V3_QUERY_LEN`] where version 3 is asked for.
#[derive(Clone, Copy, Debug)]
pub(super) struct Query<'a>(pub(super) &'a [u8]);

/// `igmpv3_mrt`, `igmpv3_qqi`: a number, or from 128 on one with an exponent.
fn decoded(code: u8) -> u64 {
    match u64::from(code) {
        value @ 0..128 => value,
        code => ((code & 0xf) | 0x10) << (((code >> 4) & 7) + 3),
    }
}

impl<'a> Query<'a> {
    pub(super) fn code(&self) -> u8 {
        self.0[1]
    }

    pub(super) fn group(&self) -> Addr {
        [self.0[4], self.0[5], self.0[6], self.0[7]]
    }

    /// The Max Resp Code of version 3, in nanoseconds.
    pub(super) fn max_delay_ns(&self) -> u64 {
        decoded(self.code()) * TENTH
    }

    /// The Querier's Robustness Variable, 0 where it is too large for the field.
    pub(super) fn robustness(&self) -> u8 {
        self.0[8] & 7
    }

    /// The Querier's Query Interval in seconds.
    pub(super) fn interval_s(&self) -> u64 {
        decoded(self.0[9])
    }

    /// How many sources the query says that it is about.
    pub(super) fn sources_said(&self) -> usize {
        usize::from(u16::from_be_bytes([self.0[10], self.0[11]]))
    }

    /// The sources, `None` where the query is too short for them.
    pub(super) fn sources(&self) -> Option<impl Iterator<Item = Addr> + 'a> {
        let sources = self.0[V3_QUERY_LEN..].get(..self.sources_said() * 4)?;
        Some(sources.chunks_exact(4).map(|s| [s[0], s[1], s[2], s[3]]))
    }
}

/// `HZ / IGMP_TIMER_SCALE`: what codes count.
pub(super) const TENTH: u64 = 100 * MS;
