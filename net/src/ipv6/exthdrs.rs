// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Extension headers (net/ipv6/exthdrs_core.c of v6.17).

const NEXTHDR_HOP: u8 = 0;
const NEXTHDR_ROUTING: u8 = 43;
const NEXTHDR_FRAGMENT: u8 = 44;
const NEXTHDR_AUTH: u8 = 51;
const NEXTHDR_NONE: u8 = 59;
const NEXTHDR_DEST: u8 = 60;

/// `ipv6_skip_exthdr` from the IPv6 header of `packet` on: the first header that is no
/// extension header, where it is, and the offset field of a Fragment header. Behind that of
/// a fragment that is not the first one, the headers are not known. `None` for a chain that
/// is cut off, or that ends without a payload.
pub(crate) fn skip(packet: &[u8]) -> Option<(u8, usize, u16)> {
    let (mut next, mut at, mut offset) = (*packet.get(6)?, 40, 0);
    loop {
        let header = match next {
            NEXTHDR_NONE => return None,
            NEXTHDR_HOP | NEXTHDR_ROUTING | NEXTHDR_FRAGMENT | NEXTHDR_AUTH | NEXTHDR_DEST => {
                packet.get(at..at + 2)?
            }
            _ => return Some((next, at, offset)),
        };
        let len = match next {
            NEXTHDR_FRAGMENT => {
                let field = packet.get(at + 2..at + 4)?;
                offset = u16::from_be_bytes([field[0], field[1]]);
                if offset & !7 != 0 {
                    return Some((next, at, offset));
                }
                8
            }
            NEXTHDR_AUTH => (usize::from(header[1]) + 2) * 4,
            _ => (usize::from(header[1]) + 1) * 8,
        };
        next = header[0];
        at += len;
    }
}
