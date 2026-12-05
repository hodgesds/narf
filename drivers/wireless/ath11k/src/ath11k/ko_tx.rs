// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Modified 2026-12-05: independent per-frame retirement follows Linux
// drivers/net/wireless/ath/ath11k/dp_tx.c::ath11k_dp_tx_completion_handler
// and net/mac80211/status.c::ieee80211_free_txskb, reference
// b90c984d615e8ce2af96f5b1411a962d83fed2ad. Reuses the NARF frame/charge
// ABI in modules/src/kabi_data.rs, https://github.com/hodgesds/narf,
// revision 8e16087caf54b97590fd0bb1ed7710d6ce8f2b80.

//! The module's copied skbs and independent host frame/charge ownership.
//! Completed frames leave immediately, without an admission-order frontier.
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

pub const RING_LEN: u32 = super::dp::DP_TCL_DATA_RING_SIZE;
pub const CAPACITY: usize = RING_LEN as usize - 1;
pub const BATCH: usize = 64;

#[derive(Debug)]
pub struct Queued {
    pub ticket: u64,
    pub frame: Vec<u8>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Owned {
    pub handle: u64,
    pub len: u32,
}
#[derive(Debug)]
pub struct CopyTx {
    queued: VecDeque<Queued>,
    pending: BTreeMap<u64, Owned>,
    next_ticket: u64,
}
impl CopyTx {
    pub fn new() -> Self {
        Self {
            queued: VecDeque::with_capacity(CAPACITY),
            pending: BTreeMap::new(),
            next_ticket: 0,
        }
    }
    /// The caller publishes TXQ sent accounting under the same admission
    /// lock before a completion can remove this owner.
    pub fn admit(&mut self, frame: &[u8], handle: u64) -> bool {
        if self.pending.len() >= CAPACITY || self.next_ticket == u64::MAX {
            return false;
        }
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        self.pending.insert(
            ticket,
            Owned {
                handle,
                len: frame.len() as u32,
            },
        );
        self.queued.push_back(Queued {
            ticket,
            frame: frame.to_vec(),
        });
        true
    }
    pub fn take_batch(&mut self) -> Vec<Queued> {
        let mut batch = Vec::with_capacity(self.queued.len().min(BATCH));
        for _ in 0..BATCH {
            let Some(q) = self.queued.pop_front() else {
                break;
            };
            batch.push(q);
        }
        batch
    }
    /// Linux frees each reclaimed skb independently. The pending record is
    /// removed before returning the sole handle, so duplicate/stale tags are
    /// harmless and an earlier uncompleted frame cannot retain this charge.
    pub fn complete(&mut self, ticket: u64) -> Option<Owned> {
        self.pending.remove(&ticket)
    }
    pub fn free(&self) -> u32 {
        (CAPACITY - self.pending.len()) as u32
    }
    pub fn has_queued(&self) -> bool {
        !self.queued.is_empty()
    }
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }
    /// The lifecycle gate excludes submission; hardware DMA lives in DP and
    /// is retained independently of these original host frames/charges.
    pub fn cancel(&mut self) -> Vec<Owned> {
        self.queued.clear();
        core::mem::take(&mut self.pending).into_values().collect()
    }
}
impl Default for CopyTx {
    fn default() -> Self {
        Self::new()
    }
}

/// An owned-frame record uses the existing NARF TXF64 ABI. Validate the
/// window before the callback borrows bytes from its trusted kernel address.
pub fn frame_window(record: &[u8]) -> Option<(u64, usize)> {
    if record.len() < 64 {
        return None;
    }
    let cpu = u64::from_le_bytes(record[0..8].try_into().ok()?);
    let size = u32::from_le_bytes(record[16..20].try_into().ok()?) as u64;
    let offset = u32::from_le_bytes(record[20..24].try_into().ok()?) as u64;
    let len = u32::from_le_bytes(record[24..28].try_into().ok()?) as u64;
    if cpu == 0 || offset.checked_add(len)? > size {
        return None;
    }
    let start = cpu.checked_add(offset)?;
    start.checked_add(len)?;
    Some((start, usize::try_from(len).ok()?))
}

pub fn link_loss_cleanup_needed(link_up: bool, suspended: bool, dead: bool) -> bool {
    !link_up && !suspended && !dead
}
