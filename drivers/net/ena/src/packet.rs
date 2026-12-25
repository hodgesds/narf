// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2015-2020 Amazon.com, Inc. or its affiliates. All rights reserved.
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_netdev.c
// Modified 2026-12-24: rewritten in Rust for NARF; a frame is parsed for the
// offsets an sk_buff would carry, and what the device can't do is done here.
// Linux kernel credits: see LICENSES.md.

//! What a frame asks of the device, and what a completion says about one.

use narf_net::{L4CsumKind, RxHashType, RxMeta, TxMeta};

use crate::hw::{self, Offloads, RxCompletion, TxHeaders, TxOffload};

/// The largest frame, segmentation included.
pub const MAX_FRAME: usize = 65535;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88A8;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

/// The checksum of an L4 header that is still to be written.
#[derive(Copy, Clone, Debug)]
struct Seed {
    /// Where the L4 header starts, and its checksum field.
    transport: usize,
    field: usize,
    /// The pseudo header's sum.
    sum: u16,
    /// The device can't finish it.
    software: bool,
    udp: bool,
}

/// How a frame is described to the device.
#[derive(Copy, Clone, Debug, Default)]
pub struct TxPlan {
    pub offload: TxOffload,
    /// `None` when nothing is asked, and the headers don't matter.
    pub headers: Option<TxHeaders>,
    seed: Option<Seed>,
}

fn word(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

fn add(sum: u32, bytes: &[u8]) -> u32 {
    let mut chunks = bytes.chunks_exact(2);
    let mut sum = chunks.by_ref().fold(sum, |s, p| s + u32::from(word(p, 0)));
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    sum
}

impl TxPlan {
    /// `ena_tx_csum`, over a frame it only reads. `None` for a frame that
    /// can't be sent.
    pub fn new(b: &[u8], meta: &TxMeta, can: Offloads, mtu: u32) -> Option<Self> {
        if !(14..=MAX_FRAME).contains(&b.len()) || meta.vlan_tag.is_some() {
            return None;
        }
        let (mut l3, mut ethertype) = (14, word(b, 12));
        while matches!(ethertype, ETH_P_8021Q | ETH_P_8021AD) {
            if b.len() < l3 + 4 {
                return None;
            }
            ethertype = word(b, l3 + 2);
            l3 += 4;
        }
        if meta.tso_mss.is_none() && b.len() > mtu as usize + l3 {
            return None;
        }
        if meta.tso_mss.is_none() && meta.csum_l4.is_none() {
            return Some(Self::default());
        }
        let ipv6 = match ethertype {
            ETH_P_IP => false,
            ETH_P_IPV6 => true,
            _ => return None,
        };
        let (l3_len, protocol, addresses) = if ipv6 {
            if b.len() < l3 + 40 || b[l3] >> 4 != 6 {
                return None;
            }
            // A header chain leaves the stack finished.
            (40, b[l3 + 6], &b[l3 + 8..l3 + 40])
        } else {
            if b.len() < l3 + 20 || b[l3] >> 4 != 4 {
                return None;
            }
            let len = usize::from(b[l3] & 15) * 4;
            // A fragment has no checksum of its own.
            if len < 20 || b.len() < l3 + len || word(b, l3 + 6) & 0x3FFF != 0 {
                return None;
            }
            (len, b[l3 + 9], &b[l3 + 12..l3 + 20])
        };
        let udp = match (protocol, meta.csum_l4) {
            (IPPROTO_TCP, None | Some(L4CsumKind::Tcp)) => false,
            (IPPROTO_UDP, Some(L4CsumKind::Udp)) if meta.tso_mss.is_none() => true,
            _ => return None,
        };
        let l4 = l3 + l3_len;
        let l4_min = if udp { 8 } else { 20 };
        if b.len() < l4 + l4_min {
            return None;
        }
        let l4_len = if udp {
            8
        } else {
            usize::from(b[l4 + 12] >> 4) * 4
        };
        if l4_len < l4_min || b.len() < l4 + l4_len {
            return None;
        }
        if let Some(mss) = meta.tso_mss {
            let too_big = usize::from(mss) + l3_len + l4_len > mtu as usize;
            if mss == 0 || !can.tso() || too_big || b.len() == l4 + l4_len {
                return None;
            }
        }
        let tso = meta.tso_mss.is_some();
        let sum = add(u32::from(protocol) + (b.len() - l4) as u32, addresses);
        let seed = Seed {
            transport: l4,
            field: l4 + if udp { 6 } else { 16 },
            sum: fold(sum),
            software: !tso && !can.tx_checksum(ipv6),
            udp,
        };
        if seed.software {
            return Some(Self {
                seed: Some(seed),
                ..Self::default()
            });
        }
        Some(Self {
            offload: TxOffload {
                l3: if ipv6 { hw::L3_IPV6 } else { hw::L3_IPV4 },
                l4: if udp { hw::L4_UDP } else { hw::L4_TCP },
                dont_fragment: !ipv6 && b[l3 + 6] & 0x40 != 0,
                tso,
                l3_csum: tso && !ipv6,
                l4_csum: true,
                l4_partial: !tso,
            },
            headers: Some(TxHeaders {
                mss: meta.tso_mss.unwrap_or(0),
                l3_offset: l3 as u8,
                l3_len: l3_len as u8,
                l4_words: if tso { (l4_len / 4) as u8 } else { 0 },
            }),
            seed: Some(seed),
        })
    }

    /// Whether [`Self::write_headers`] changes the frame.
    pub fn touches_frame(&self) -> bool {
        self.seed.is_some()
    }

    /// Write the L4 checksum field: the pseudo header's sum for the device
    /// to go on from, or the whole checksum (`skb_checksum_help`). `b` is
    /// the frame the plan was made for.
    pub fn write_headers(&self, b: &mut [u8]) {
        let Some(s) = self.seed else {
            return;
        };
        let mut value = s.sum;
        if s.software {
            b[s.field..s.field + 2].fill(0);
            value = !fold(add(u32::from(s.sum), &b[s.transport..]));
            // Zero would say there is none.
            if s.udp && value == 0 {
                value = 0xFFFF;
            }
        }
        b[s.field..s.field + 2].copy_from_slice(&value.to_be_bytes());
    }
}

/// What `ena_rx_checksum` made of a packet.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxChecksum {
    Good,
    Bad,
    /// The device can check but did not.
    Unchecked,
    /// Not a packet with a checksum the device knows.
    None,
}

pub fn rx_checksum(c: &RxCompletion) -> RxChecksum {
    let s = c.status;
    if s.fragment() {
        return RxChecksum::None;
    }
    if s.l3() == hw::L3_IPV4 && s.l3_error() {
        return RxChecksum::Bad;
    }
    if s.l4() != hw::L4_TCP && s.l4() != hw::L4_UDP {
        return RxChecksum::None;
    }
    if s.l4_error() {
        RxChecksum::Bad
    } else if s.l4_checked() {
        RxChecksum::Good
    } else {
        RxChecksum::Unchecked
    }
}

/// `ena_rx_checksum` and `ena_set_rx_hash`: what the stack is told.
pub fn rx_meta(c: &RxCompletion, checksum: bool) -> RxMeta {
    let s = c.status;
    let good = checksum && rx_checksum(c) == RxChecksum::Good;
    let l4 = matches!(s.l4(), hw::L4_TCP | hw::L4_UDP) && !s.fragment();
    RxMeta {
        csum_l3: good && s.l3() == hw::L3_IPV4,
        csum_l4: good,
        gro_segs: 1,
        rx_hash: c.hash,
        rx_hash_type: if l4 { RxHashType::L4 } else { RxHashType::None },
        ..RxMeta::default()
    }
}
