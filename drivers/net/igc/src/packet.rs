// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/igc/. See LICENSES.md.

//! Checked advanced-descriptor packet preparation; no packet bytes are
//! published before validation and checksum seed construction succeeds.

use super::igc::{AdvTxCtxtDesc, IgcError};
use narf_net::{L4CsumKind, RxMeta, TxMeta};

pub(crate) const MAX_TSO: usize = 65535;
pub(crate) const MAX_MTU: u32 = 9216;

#[derive(Debug)]
pub(crate) struct TxPlan {
    pub context: Option<AdvTxCtxtDesc>,
    pub command: u32,
    pub info: u32,
    /// The header fields `igc_tso` / `igc_tx_csum` rewrite, applied by
    /// [`TxPlan::write_headers`] once the frame is certain to be posted.
    seed: Option<HeaderSeed>,
}

/// The checksum seed and header fields an offloaded frame needs rewritten
/// before the device reads it.
#[derive(Clone, Copy, Debug)]
struct HeaderSeed {
    mac: usize,
    transport: usize,
    csum: usize,
    sum: u16,
    sctp: bool,
    ipv4: bool,
    tso: bool,
}

fn invalid() -> IgcError {
    IgcError::Other("invalid packet/offload request")
}
fn word(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

impl TxPlan {
    /// [`TxPlan::plan`] followed by [`TxPlan::write_headers`].
    pub(crate) fn prepare(
        b: &mut [u8],
        meta: TxMeta,
        queue: usize,
        mtu: u32,
    ) -> Result<Self, IgcError> {
        let plan = Self::plan(b, meta, queue, mtu)?;
        plan.write_headers(b);
        Ok(plan)
    }

    /// Validate the frame and build its descriptors without touching it, so
    /// a frame refused as busy goes back to the qdisc untouched (Linux
    /// `igc_xmit_frame_ring` returns `NETDEV_TX_BUSY` from
    /// `igc_maybe_stop_tx` before `igc_tso` edits the headers).
    pub(crate) fn plan(b: &[u8], meta: TxMeta, _queue: usize, mtu: u32) -> Result<Self, IgcError> {
        if b.len() < 14 || b.len() > MAX_TSO {
            return Err(invalid());
        }
        let mut mac = 14;
        let mut ethertype = word(b, 12);
        if ethertype == 0x8100 || ethertype == 0x88a8 {
            if b.len() < 18 || meta.vlan_tag.is_some() {
                return Err(invalid());
            }
            ethertype = word(b, 16);
            mac = 18;
        }
        if meta.tso_mss.is_none() && b.len() > mtu as usize + mac {
            return Err(invalid());
        }
        let mut context = meta.vlan_tag.map(|v| AdvTxCtxtDesc {
            vlan_macip_lens: (u32::from(v) << 16) | ((mac as u32) << 9),
            type_tucmd_mlhl: 0x20200000,
            // Linux igc never enables IGC_RING_FLAG_TX_CTX_IDX (the
            // corresponding igb flag is for 82575). Use context index 0
            // in both context and data descriptors on I225/I226.
            mss_l4len_idx: 0,
            ..Default::default()
        });
        let mut command = 0x22300000; // DEXT + DATA + IFCS
        if meta.vlan_tag.is_some() {
            command |= 1 << 30;
        }
        let mut info = (b.len() as u32) << 14;
        let mut seed = None;
        if meta.csum_l4.is_some() || meta.tso_mss.is_some() {
            let (ip, protocol, addresses) = match ethertype {
                0x0800 => {
                    if b.len() < mac + 20 || b[mac] >> 4 != 4 {
                        return Err(invalid());
                    }
                    let ihl = usize::from(b[mac] & 15) * 4;
                    if !(20..=60).contains(&ihl)
                        || b.len() < mac + ihl
                        || word(b, mac + 6) & 0x3fff != 0
                        || usize::from(word(b, mac + 2)) != b.len() - mac
                    {
                        return Err(invalid());
                    }
                    (ihl, b[mac + 9], &b[mac + 12..mac + 20])
                }
                0x86dd => {
                    if b.len() < mac + 40
                        || b[mac] >> 4 != 6
                        || usize::from(word(b, mac + 4)) != b.len() - mac - 40
                    {
                        return Err(invalid());
                    }
                    // Extension headers need software checksum/segmentation.
                    (40, b[mac + 6], &b[mac + 8..mac + 40])
                }
                _ => return Err(invalid()),
            };
            let tcp = protocol == 6;
            let sctp = protocol == 132;
            if (protocol != 6 && protocol != 17 && !sctp)
                || meta.csum_l4.is_some_and(|k| {
                    k != if tcp {
                        L4CsumKind::Tcp
                    } else if sctp {
                        L4CsumKind::Sctp
                    } else {
                        L4CsumKind::Udp
                    }
                })
                || (meta.tso_mss.is_some() && !tcp)
            {
                return Err(invalid());
            }
            let transport = mac + ip;
            let l4 = if tcp {
                if b.len() < transport + 20 {
                    return Err(invalid());
                }
                usize::from(b[transport + 12] >> 4) * 4
            } else if sctp {
                12
            } else {
                8
            };
            if l4 < if tcp { 20 } else { 8 }
                || b.len() < transport + l4
                || (!tcp && !sctp && usize::from(word(b, transport + 4)) != b.len() - transport)
            {
                return Err(invalid());
            }
            let header = transport + l4;
            if let Some(mss) = meta.tso_mss {
                if mss == 0
                    || usize::from(mss) + ip + l4 > mtu as usize
                    || header > 255
                    || header == b.len()
                {
                    return Err(invalid());
                }
            }
            let mut sum = u32::from(protocol);
            for pair in addresses.chunks_exact(2) {
                sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
            }
            if meta.tso_mss.is_none() {
                sum += (b.len() - transport) as u32;
            }
            while sum >> 16 != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let csum = transport + if tcp { 16 } else { 6 };
            let ipv4 = ethertype == 0x0800;
            seed = Some(HeaderSeed {
                mac,
                transport,
                csum,
                sum: sum as u16,
                sctp,
                ipv4,
                tso: meta.tso_mss.is_some(),
            });
            if meta.tso_mss.is_some() {
                command |= 1 << 31;
                info = ((b.len() - header) as u32) << 14;
            }
            info |= 0x200 | if ipv4 { 0x100 } else { 0 };
            context = Some(AdvTxCtxtDesc {
                vlan_macip_lens: (u32::from(meta.vlan_tag.unwrap_or(0)) << 16)
                    | ((mac as u32) << 9)
                    | ip as u32,
                launch_time: 0,
                type_tucmd_mlhl: 0x20200000
                    | if ipv4 { 0x400 } else { 0 }
                    | if tcp {
                        0x800
                    } else if sctp {
                        0x1000
                    } else {
                        0
                    },
                mss_l4len_idx: (u32::from(meta.tso_mss.unwrap_or(0)) << 16) | ((l4 as u32) << 8),
            });
        }
        Ok(Self {
            context,
            command,
            info,
            seed,
        })
    }

    /// Write the checksum seed and the header fields the plan needs: the
    /// L4 pseudo-header sum (SCTP: a zeroed CRC), a zeroed IPv4 header
    /// checksum, and for TSO a zeroed IP length. `b` is the frame
    /// [`TxPlan::plan`] validated.
    pub(crate) fn write_headers(&self, b: &mut [u8]) {
        let Some(s) = self.seed else {
            return;
        };
        if s.sctp {
            b[s.transport + 8..s.transport + 12].fill(0);
        } else {
            b[s.csum..s.csum + 2].copy_from_slice(&s.sum.to_be_bytes());
        }
        if s.ipv4 {
            b[s.mac + 10..s.mac + 12].fill(0);
        }
        if s.tso {
            let at = s.mac + if s.ipv4 { 2 } else { 4 };
            b[at..at + 2].fill(0);
        }
    }
}

pub(crate) fn rx_metadata(status: u32, hash: u32) -> RxMeta {
    let checksum = status & 4 == 0; // IXSM overrides computed flags.
    RxMeta {
        timestamp_ns: None,
        csum_l3: checksum && status & 0x40 != 0 && status & 0x40000000 == 0,
        csum_l4: checksum && status & 0x30 != 0 && status & 0x20000000 == 0,
        vlan_tag: None,
        gro_segs: 1,
        rx_hash: hash,
        ..RxMeta::default()
    }
}
