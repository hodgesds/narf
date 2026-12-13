// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.
// Modified 2026-12-05: per-frame TX ownership follows Linux ath11k
// dp_tx.c::ath11k_dp_tx_completion_handler and mac80211/status.c skb free,
// Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad. Reuses NARF's owned-frame
// ABI (modules/src/kabi_data.rs), https://github.com/hodgesds/narf,
// revision 8e16087caf54b97590fd0bb1ed7710d6ce8f2b80.

//! ath11k adapter for the shared wireless scheduler and TX status.

use alloc::vec::Vec;

use narf_net_queue::QueueReadiness;
use narf_wireless::{
    txq::{TxPacket, TxQueues as Scheduler},
    AccessCategory::{Background, BestEffort, Video, Voice},
};

pub use narf_wireless::txq::{
    TxqStats, CODEL_INTERVAL_MS, CODEL_MTU, CODEL_TARGET_MS, FQ_FLOW_COUNT, FQ_LIMIT,
    FQ_MEMORY_LIMIT, FQ_QUANTUM, NUM_ACS, NUM_TIDS,
};

use super::dp_ring::ETH_HLEN;
use super::tx_hdr::{self, ac};

/// The number of hardware queues ath11k exposes.
pub const ATH11K_HW_MAX_QUEUES: usize = 4;

/// `enum queue_stop_reason` (net/mac80211/ieee80211_i.h).
pub mod reason {
    pub const DRIVER: u32 = 0;
    pub const PS: u32 = 1;
    pub const CSA: u32 = 2;
    pub const AGGREGATION: u32 = 3;
    pub const SUSPEND: u32 = 4;
    pub const SKB_ADD: u32 = 5;
    pub const OFFCHANNEL: u32 = 6;
    pub const FLUSH: u32 = 7;
    pub const TDLS_TEARDOWN: u32 = 8;
    pub const RESERVE_TID: u32 = 9;
    pub const IFTYPE_CHANGE: u32 = 10;
    pub const DFS_CAC: u32 = 11;
}

/// The hardware queue of access category `ac` (`vif->hw_queue[ac]`):
/// VO → 0, VI → 1, BE → 2, BK → 0.
pub const fn hw_queue(ac: u16) -> usize {
    ac as usize % (ATH11K_HW_MAX_QUEUES - 1)
}

/// The access category for a TID (`ieee80211_ac_from_tid`).
pub const fn ac_for_tid(tid: u8) -> u16 {
    tx_hdr::IEEE802_1D_TO_AC[tid as usize & 7]
}

/// One queued frame: the Ethernet frame from the stack, its
/// Private correlation attached to the real skb/MSDU lifetime. The module
/// keeps the sole host frame handle; a duplicate/stale terminal tag cannot
/// release it twice. A tag is not a requested over-the-air ACK-status ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostTxTag {
    pub vdev_id: u32,
    pub ticket: u64,
}

/// `CHECKSUM_PARTIAL` flag (`skb->ip_summed`) and, when the sender asked
/// for the TX status, its ack id (`IEEE80211_TX_CTL_REQ_TX_STATUS` +
/// `info->status_data` from `ieee80211_store_ack_skb`). `no_encrypt` is
/// `IEEE80211_TX_INTFL_DONT_ENCRYPT` for an nl80211 control-port frame or
/// an ordinary Ethernet frame matching an association configured with
/// `CONTROL_PORT_NO_ENCRYPT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queued {
    pub eth: Vec<u8>,
    pub csum_partial: bool,
    pub no_encrypt: bool,
    pub ack_id: Option<u32>,
    pub host: Option<HostTxTag>,
}

impl TxPacket for Queued {
    fn flow_hash(&self) -> u32 {
        flow_hash(&self.eth)
    }

    fn packet_len(&self) -> usize {
        self.eth.len()
    }

    fn retained_bytes(&self) -> usize {
        self.eth.capacity()
    }

    fn mark_congestion(&mut self) -> bool {
        mark_ecn(&mut self.eth)
    }
}

#[derive(Debug, Default)]
struct QueueStops([u32; ATH11K_HW_MAX_QUEUES]);

impl QueueReadiness<u8> for QueueStops {
    fn can_dequeue(&self, tid: u8) -> bool {
        self.0[hw_queue(ac_for_tid(tid))] == 0
    }
}

/// Shared per-vdev software scheduling with ath11k's hardware stop reasons.
#[derive(Debug, Default)]
pub struct TxQueues {
    scheduler: Scheduler<Queued>,
    stops: QueueStops,
}

impl TxQueues {
    pub fn with_limits(limit: usize, memory_limit: usize) -> Self {
        Self {
            scheduler: Scheduler::with_limits(limit, memory_limit),
            stops: QueueStops::default(),
        }
    }

    pub fn len(&self, ac: u16) -> usize {
        self.scheduler
            .len([Voice, Video, BestEffort, Background][usize::from(ac & 3)])
    }

    pub fn len_tid(&self, tid: u8) -> usize {
        self.scheduler.len_tid(tid)
    }

    pub fn backlog(&self) -> usize {
        self.scheduler.backlog()
    }

    pub fn is_empty(&self) -> bool {
        self.scheduler.is_empty()
    }

    pub fn stats(&self) -> &TxqStats {
        &self.scheduler.stats
    }

    pub fn enqueue(&mut self, tid: u8, now_ms: u64, frame: Queued) -> Vec<Queued> {
        self.scheduler.enqueue(tid, now_ms, frame)
    }

    pub fn dequeue(&mut self, now_ms: u64) -> Option<(u16, Queued)> {
        self.scheduler
            .dequeue(now_ms, &self.stops)
            .map(|(tid, frame)| (ac_for_tid(tid), frame))
    }

    pub fn take_dropped(&mut self) -> Vec<Queued> {
        self.scheduler.take_dropped()
    }

    pub fn take_any(&mut self) -> Option<Queued> {
        self.scheduler.take_any()
    }

    pub fn purge(&mut self) -> u32 {
        self.scheduler.purge()
    }

    pub fn stop_reasons(&self, queue: usize) -> u32 {
        self.stops.0[queue % ATH11K_HW_MAX_QUEUES]
    }

    /// `ieee80211_stop_queues_by_reason(hw, queues, reason, false)` for
    /// the hardware queues in the bitmap `queues`.
    pub fn stop(&mut self, queues: u32, reason: u32) {
        for (i, s) in self.stops.0.iter_mut().enumerate() {
            if queues & (1 << i) != 0 {
                *s |= 1 << reason;
            }
        }
    }

    /// `ieee80211_wake_queues_by_reason(hw, queues, reason, false)`.
    pub fn wake(&mut self, queues: u32, reason: u32) {
        for (i, s) in self.stops.0.iter_mut().enumerate() {
            if queues & (1 << i) != 0 {
                *s &= !(1 << reason);
            }
        }
    }

    /// `ieee80211_get_vif_queues` for the station vif: every AC's hardware
    /// queue (+ the CAB queue, unused by a station).
    pub const fn vif_queues() -> u32 {
        (1 << hw_queue(ac::VO))
            | (1 << hw_queue(ac::VI))
            | (1 << hw_queue(ac::BE))
            | (1 << hw_queue(ac::BK))
    }
}

/// Stable fallback for Linux's `skb_get_hash()`. It includes every Ethernet
/// byte for non-IP traffic; IP packets use network addresses, transport
/// protocol and ports so one 5-tuple shares an fq flow across payloads.
pub fn flow_hash(eth: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32; // FNV-1a offset basis
    let mut mix = |bytes: &[u8]| {
        for &byte in bytes {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
    };
    let Some((ethertype, l3)) = ethernet_l3(eth) else {
        mix(eth);
        return nonzero_hash(hash);
    };
    match ethertype {
        tx_hdr::ETH_P_IP if eth.len() >= l3 + 20 && eth[l3] >> 4 == 4 => {
            let ihl = usize::from(eth[l3] & 0x0f) * 4;
            if ihl < 20 || eth.len() < l3 + ihl {
                mix(eth);
            } else {
                mix(&eth[l3 + 9..l3 + 10]);
                mix(&eth[l3 + 12..l3 + 20]);
                if matches!(eth[l3 + 9], 6 | 17 | 33 | 132) && eth.len() >= l3 + ihl + 4 {
                    mix(&eth[l3 + ihl..l3 + ihl + 4]);
                }
            }
        }
        tx_hdr::ETH_P_IPV6 if eth.len() >= l3 + 40 && eth[l3] >> 4 == 6 => {
            mix(&eth[l3 + 6..l3 + 7]);
            mix(&eth[l3 + 8..l3 + 40]);
            if matches!(eth[l3 + 6], 6 | 17 | 33 | 132) && eth.len() >= l3 + 44 {
                mix(&eth[l3 + 40..l3 + 44]);
            }
        }
        _ => mix(eth),
    }
    nonzero_hash(hash)
}

fn nonzero_hash(hash: u32) -> u32 {
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Returns `(EtherType, L3 offset)` and accepts up to two in-band VLAN tags.
fn ethernet_l3(eth: &[u8]) -> Option<(u16, usize)> {
    if eth.len() < ETH_HLEN {
        return None;
    }
    let mut ty = u16::from_be_bytes([eth[12], eth[13]]);
    let mut off = ETH_HLEN;
    for _ in 0..2 {
        if !matches!(ty, 0x8100 | 0x88a8 | 0x9100) {
            break;
        }
        if eth.len() < off + 4 {
            return None;
        }
        ty = u16::from_be_bytes([eth[off + 2], eth[off + 3]]);
        off += 4;
    }
    Some((ty, off))
}

/// Linux's `INET_ECN_set_ce(skb)` as applied by mac80211's ECN-enabled
/// CoDel. Non-ECT packets return false and follow CoDel's drop path. IPv4
/// header checksums are recomputed after changing the TOS byte; IPv6 has none.
fn mark_ecn(eth: &mut [u8]) -> bool {
    let Some((ethertype, l3)) = ethernet_l3(eth) else {
        return false;
    };
    match ethertype {
        tx_hdr::ETH_P_IP if eth.len() >= l3 + 20 && eth[l3] >> 4 == 4 => {
            let ihl = usize::from(eth[l3] & 0x0f) * 4;
            if ihl < 20 || eth.len() < l3 + ihl || !matches!(eth[l3 + 1] & 3, 1 | 2) {
                return false;
            }
            eth[l3 + 1] |= 3;
            eth[l3 + 10] = 0;
            eth[l3 + 11] = 0;
            let check = ipv4_checksum(&eth[l3..l3 + ihl]);
            eth[l3 + 10..l3 + 12].copy_from_slice(&check.to_be_bytes());
            true
        }
        tx_hdr::ETH_P_IPV6 if eth.len() >= l3 + 40 && eth[l3] >> 4 == 6 => {
            let traffic_class = ((eth[l3] & 0x0f) << 4) | (eth[l3 + 1] >> 4);
            if !matches!(traffic_class & 3, 1 | 2) {
                return false;
            }
            let ce = traffic_class | 3;
            eth[l3] = (eth[l3] & 0xf0) | (ce >> 4);
            eth[l3 + 1] = (ce << 4) | (eth[l3 + 1] & 0x0f);
            true
        }
        _ => false,
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for word in header.chunks_exact(2) {
        sum = sum.saturating_add(u32::from(u16::from_be_bytes([word[0], word[1]])));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff).saturating_add(sum >> 16);
    }
    !(sum as u16)
}

// ── TX status (`ieee80211_tx_status_ext` inputs) ─────────────────────

/// `ieee80211_store_ack_skb`: ack ids are `idr_alloc(.., 1, 0x2000)`.
pub const ACK_ID_START: u32 = 1;
pub const ACK_ID_END: u32 = 0x2000;

/// What mac80211 learns about one transmitted MSDU.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TxStatus {
    /// `IEEE80211_TX_STAT_ACK`.
    pub acked: bool,
    /// Freed without a status (`ieee80211_free_txskb`: no vif, no peer /
    /// station, refused before TCL, purged) — reported as not acked
    /// (`ieee80211_report_used_skb(.., dropped = true)`).
    pub dropped: bool,
    /// `info->status.ack_signal` (dBm) when
    /// `IEEE80211_TX_STATUS_ACK_SIGNAL_VALID`.
    pub ack_signal: Option<i32>,
}

impl TxStatus {
    pub const DROPPED: TxStatus = TxStatus {
        acked: false,
        dropped: true,
        ack_signal: None,
    };
}

/// The status of one completion, as `ath11k_dp_tx_htt_tx_complete_buf`
/// (firmware release: `ts->acked` = HTT_TX_COMP_STATUS_OK) and
/// `ath11k_dp_tx_complete_msdu` (TQM release: FRAME_ACKED) build it.
/// Neither path sees `IEEE80211_TX_CTL_NO_ACK` here (a station's frames
/// go to the BSSID, never a group address). The ack signal is
/// `ack_rssi` (+ `ATH11K_DEFAULT_NOISE_FLOOR` unless the firmware has
/// `WMI_TLV_SERVICE_HW_DB2DBM_CONVERSION_SUPPORT`). `vif` false
/// (`skb_cb->vif` cleared by `ath11k_mac_vif_unref`) or `sta` false
/// (`ath11k_peer_find_by_id` → no peer / `peer->sta`) frees the frame
/// instead: dropped.
pub fn tx_status(acked: bool, ack_rssi: u8, db2dbm: bool, vif: bool, sta: bool) -> TxStatus {
    if !vif || !sta {
        return TxStatus::DROPPED;
    }
    let ack_signal = acked.then(|| {
        let s = ack_rssi as i32;
        if db2dbm {
            s
        } else {
            s + super::wmi::ATH11K_DEFAULT_NOISE_FLOOR
        }
    });
    TxStatus {
        acked,
        dropped: false,
        ack_signal,
    }
}
