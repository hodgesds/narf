// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ip_options.c (ip_options_get,
// __ip_options_compile, ip_options_build).
// Linux kernel credits: see LICENSES.md.

//! The options in the IPv4 headers of what a socket sends (`IP_OPTIONS`, and
//! `IP_RETOPTS` of one send).

use alloc::vec::Vec;

use super::{
    current_timestamp, IPOPT_CIPSO, IPOPT_END, IPOPT_LSRR, IPOPT_NOOP, IPOPT_RA, IPOPT_RR,
    IPOPT_SSRR, IPOPT_TIMESTAMP, MAX_LEN, TS_PRESPEC, TS_TSANDADDR, TS_TSONLY,
};
use crate::pkt::{ip_checksum, IPV4_HDR_LEN};

/// `struct ip_options` of a sender. Where an option is, is counted from the first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpOptions {
    /// What the socket gave, in whole words.
    given: Vec<u8>,
    /// What the header has.
    data: Vec<u8>,
    /// `faddr`: the first node of a source route.
    first_hop: Option<[u8; 4]>,
    /// `is_strictroute`.
    pub strict: bool,
    /// `srr`: a source route.
    source_route: Option<usize>,
    /// `rr_needaddr`, `ts_needaddr`, `ts_needtime`: where this host writes its address
    /// or the time.
    own_address: [Option<usize>; 2],
    time: Option<usize>,
}

impl IpOptions {
    /// `ip_options_get`: the options `given`, at most [`MAX_LEN`] bytes of them, or
    /// `None` where one of them is not well-formed. `privileged` is whether the
    /// sender has CAP_NET_RAW, `is_unicast` is `inet_addr_type` == RTN_UNICAST: an
    /// address that is neither of this host nor for several.
    pub fn compile(
        given: &[u8],
        privileged: bool,
        is_unicast: impl Fn([u8; 4]) -> bool,
    ) -> Option<Self> {
        if given.len() > MAX_LEN {
            return None;
        }
        let mut data = given.to_vec();
        data.resize(given.len().next_multiple_of(4), IPOPT_END);
        let mut options = Self {
            given: data.clone(),
            data,
            ..Self::default()
        };
        let mut seen = Seen::default();
        let mut at = 0;
        while at < options.data.len() {
            match options.data[at] {
                IPOPT_END => {
                    options.data[at..].fill(IPOPT_END);
                    options.given[at..].fill(IPOPT_END);
                    break;
                }
                IPOPT_NOOP => {
                    at += 1;
                    continue;
                }
                _ => {}
            }
            let len = usize::from(*options.data.get(at + 1)?);
            if len < 2 || at + len > options.data.len() {
                return None;
            }
            options.one(at, len, privileged, &is_unicast, &mut seen)?;
            at += len;
        }
        Some(options)
    }

    /// The option of `len` bytes at `at`.
    fn one(
        &mut self,
        at: usize,
        len: usize,
        privileged: bool,
        is_unicast: &impl Fn([u8; 4]) -> bool,
        seen: &mut Seen,
    ) -> Option<()> {
        let kind = self.data[at];
        let option = self.data.get_mut(at..at + len)?;
        match kind {
            IPOPT_SSRR | IPOPT_LSRR => {
                if self.source_route.is_some() || len < 7 || option[2] != 4 || (len - 3) % 4 != 0 {
                    return None;
                }
                self.first_hop = option[3..7].try_into().ok();
                // The destination takes the place that this leaves at the end.
                option.copy_within(7.., 3);
                self.strict = kind == IPOPT_SSRR;
                self.source_route = Some(at);
            }
            IPOPT_RR => {
                if core::mem::replace(&mut seen.record, true) || len < 3 || option[2] < 4 {
                    return None;
                }
                let next = usize::from(option[2]);
                if next <= len {
                    if next + 3 > len {
                        return None;
                    }
                    self.own_address[0] = Some(at + next - 1);
                    option[2] += 4;
                }
            }
            IPOPT_TIMESTAMP => {
                if core::mem::replace(&mut seen.time, true) || len < 4 || option[2] < 5 {
                    return None;
                }
                self.timestamp(at, len, privileged, is_unicast)?;
            }
            IPOPT_RA if len < 4 => return None,
            IPOPT_RA => {}
            IPOPT_CIPSO => {
                if !privileged || core::mem::replace(&mut seen.cipso, true) {
                    return None;
                }
            }
            _ if !privileged => return None,
            _ => {}
        }
        Some(())
    }

    /// `IPOPT_TIMESTAMP` of `len` bytes at `at`.
    fn timestamp(
        &mut self,
        at: usize,
        len: usize,
        privileged: bool,
        is_unicast: &impl Fn([u8; 4]) -> bool,
    ) -> Option<()> {
        let option = self.data.get_mut(at..at + len)?;
        let next = usize::from(option[2]);
        let flag = option[3] & 0xf;
        if next > len {
            // Every entry is taken: whoever comes next counts what has no room.
            let overflow = option[3] >> 4;
            return (flag == TS_PRESPEC || overflow != 15).then_some(());
        }
        if next + 3 > len {
            return None;
        }
        if matches!(flag, TS_TSANDADDR | TS_PRESPEC) && next + 7 > len {
            return None;
        }
        match flag {
            TS_TSONLY => {
                option[2] += 4;
                self.time = Some(at + next - 1);
            }
            TS_TSANDADDR => {
                option[2] += 8;
                self.own_address[1] = Some(at + next - 1);
                self.time = Some(at + next + 3);
            }
            TS_PRESPEC => {
                let address = option.get(next - 1..next + 3)?.try_into().ok()?;
                if !is_unicast(address) {
                    option[2] += 8;
                    self.time = Some(at + next + 3);
                }
            }
            _ if !privileged => return None,
            _ => {}
        }
        Some(())
    }

    /// `opt->optlen`.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// As the socket reads them (`IP_OPTIONS`; `ip_options_undo`): this host has
    /// written nothing yet.
    pub fn given(&self) -> Vec<u8> {
        let mut data = self.given.clone();
        for at in self.own_address.into_iter().flatten().chain(self.time) {
            data[at..at + 4].fill(0);
        }
        data
    }

    /// `opt->srr ? opt->faddr : daddr`: where a packet for `destination` is sent first.
    pub fn first_hop(&self, destination: [u8; 4]) -> [u8; 4] {
        self.first_hop.unwrap_or(destination)
    }

    /// `ip_options_build`: `frame`, whose IPv4 header without options starts at `ll`,
    /// with them. The packet is for `destination` in the end.
    pub(crate) fn insert(&self, frame: &[u8], ll: usize, destination: [u8; 4]) -> Vec<u8> {
        let start = ll + IPV4_HDR_LEN;
        let Some((header, body)) = frame.split_at_checked(start) else {
            return frame.to_vec();
        };
        let mut out = Vec::with_capacity(frame.len() + self.data.len());
        out.extend_from_slice(header);
        out.extend_from_slice(&self.data);
        out.extend_from_slice(body);
        let source = [
            header[ll + 12],
            header[ll + 13],
            header[ll + 14],
            header[ll + 15],
        ];
        let packet = &mut out[ll..];
        let options = &mut packet[IPV4_HDR_LEN..];
        if let Some(at) = self.source_route {
            let end = at + usize::from(options[at + 1]);
            options[end - 4..end].copy_from_slice(&destination);
        }
        for at in self.own_address.into_iter().flatten() {
            options[at..at + 4].copy_from_slice(&source);
        }
        if let Some(at) = self.time {
            options[at..at + 4].copy_from_slice(&current_timestamp());
        }
        let header_len = IPV4_HDR_LEN + self.data.len();
        packet[0] = (4 << 4) | (header_len / 4) as u8;
        let total = u16::from_be_bytes([packet[2], packet[3]]) + self.data.len() as u16;
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[10..12].fill(0);
        let sum = ip_checksum(&packet[..header_len]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        out
    }
}

/// The options that a header has once at most.
#[derive(Default)]
struct Seen {
    record: bool,
    time: bool,
    cipso: bool,
}
