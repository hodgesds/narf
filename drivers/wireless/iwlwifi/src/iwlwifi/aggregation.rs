// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! MLD TX A-MPDU completion and host RX Block Ack reordering.
//! TX session setup/retries are firmware-owned (Linux TX_AMPDU_SETUP_IN_HW).
//! RX accepts immediate BA up to the negotiated PHY's mac80211 window
//! (HT/VHT 64, HE 256, EHT 1024; #2997) and no A-MSDU inside A-MPDU
//! unless the native nested owner admits it.

use super::{
    boot_context::{put16, put32},
    data_queue::DataQueue,
    scan_api,
};
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::vec::Vec;

/// mac80211 `IEEE80211_MAX_AMPDU_BUF_HT` / `_HE` / `_EHT`
/// (include/linux/ieee80211-ht.h): the recipient BA window cap by
/// negotiated PHY. Linux iwlwifi passes the negotiated buffer size
/// through with no driver cap (`mvm/mac80211.c`); mac80211 bounds it
/// by these, so they are the whole admission policy here.
pub const MAX_WINDOW_HT: u16 = 64;
pub const MAX_WINDOW_HE: u16 = 256;
pub const MAX_WINDOW_EHT: u16 = 1024;
pub const MAX_WINDOW: u16 = MAX_WINDOW_EHT;
pub const MAX_TIDS: usize = 8;
/// `WLAN_EID_ADDBA_EXT` and its `IEEE80211_ADDBA_EXT_*` bits: an
/// HE/EHT ADDBA carries this element; bits 7:5 are the buffer size's
/// bits above the parameter field's low 10 (1024 is low 0, ext 1).
const ADDBA_EXT_ID: u8 = 159;
const ADDBA_EXT_NO_FRAG: u8 = 1 << 0;
const ADDBA_EXT_BUF_SHIFT: u16 = 10;
/// `WLAN_STATUS_INVALID_QOS_PARAM`: mac80211's answer to a window
/// above the PHY cap (declined, never clamped).
pub const STATUS_INVALID_QOS_PARAM: u16 = 38;

/// The mac80211 `max_buf_size` for a peer with these negotiated PHY
/// facts (`agg-rx.c::__ieee80211_start_rx_ba_session`).
pub fn max_window(he: bool, eht: bool) -> u16 {
    if eht {
        MAX_WINDOW_EHT
    } else if he {
        MAX_WINDOW_HE
    } else {
        MAX_WINDOW_HT
    }
}

/// Admit a parsed ADDBA request's window for a peer with these
/// negotiated PHY facts, mac80211-style: the extension element's
/// buffer-size bits count only for an EHT peer
/// (`ieee80211_retrieve_addba_ext_data`), a request above the PHY cap
/// is declined with `STATUS_INVALID_QOS_PARAM`, and a request of 0
/// selects the cap. `Ok` is the session window.
pub fn admit(window: u16, ext: Option<u8>, he: bool, eht: bool) -> Result<u16, u16> {
    let cap = max_window(he, eht);
    let requested = if eht {
        window | u16::from(ext.unwrap_or(0) >> 5) << ADDBA_EXT_BUF_SHIFT
    } else {
        window
    };
    if requested > cap {
        Err(STATUS_INVALID_QOS_PARAM)
    } else if requested == 0 {
        Ok(cap)
    } else {
        Ok(requested)
    }
}

/// Qu API77 uses this exact compressed notification, not an inferred BA bitmap.
/// Validate the complete envelope before the shared atomic prefix reclaimer.
pub(super) fn validate_gen2_tx_ba(body: &[u8]) -> Result<(), &'static str> {
    if body.len() < 32
        || u32::from_le_bytes(body[..4].try_into().unwrap()) > 5
        || body[4] != 0
        || body[19] != 0
    {
        return Err("Gen2 compressed BA header");
    }
    let count = usize::from(u16::from_le_bytes([body[28], body[29]]));
    let debug_count = usize::from(u16::from_le_bytes([body[30], body[31]]));
    if count > 1
        || debug_count > 8
        || body.len() != 32 + (count * 8).max(debug_count * 4)
        || count == 1 && (body[37] != 0 || body[38..40] != [0, 0])
    {
        return Err("Gen2 compressed BA TID0 extent/reserved");
    }
    Ok(())
}

/// Validate all entries before reclaiming any DMA, including duplicates and
/// station/TID ownership. Counts use checked arithmetic before slicing.
pub fn complete_tx_ba(queues: &mut [DataQueue], body: &[u8]) -> Result<(), &'static str> {
    if body.len() < 32 || body[4] != 0 {
        return Err("invalid compressed BA header/station");
    }
    let count = u16::from_le_bytes(body[28..30].try_into().unwrap()) as usize;
    // Linux treats the trailing union as TFD entries; RA/TID information is
    // firmware debug data, not an appended array with a host-owned layout.
    if count > queues.len() || body.len() < 32 + count * 8 {
        return Err("invalid compressed BA length/count");
    }
    let mut updates = Vec::with_capacity(count);
    for entry in body[32..32 + count * 8].chunks_exact(8) {
        let id = u16::from_le_bytes(entry[..2].try_into().unwrap());
        let ssn = u16::from_le_bytes(entry[2..4].try_into().unwrap());
        let index = queues
            .iter()
            .position(|q| q.id() == Some(id))
            .ok_or("BA for unknown TX queue")?;
        if updates.iter().any(|&(old, _)| old == index) {
            return Err("duplicate queue in compressed BA");
        }
        queues[index].validate_ba(body[4], entry[5], ssn)?;
        updates.push((index, ssn));
    }
    for (index, ssn) in updates {
        queues[index].reclaim(ssn)?;
    }
    Ok(())
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Action {
    Add {
        token: u8,
        tid: u8,
        /// The parameter field's low 10 buffer-size bits, unadmitted:
        /// [`admit`] applies the PHY cap and extension bits.
        window: u16,
        ssn: u16,
        timeout: u16,
        immediate: bool,
        /// The ADDBA Extension element's octet, when the request
        /// carried a parseable one (HE/EHT peers).
        ext: Option<u8>,
    },
    Delete {
        tid: u8,
        originator: bool,
    },
}
pub fn action(bytes: &[u8]) -> Option<Action> {
    if bytes.first() != Some(&3) {
        return None;
    }
    match *bytes.get(1)? {
        0 if bytes.len() >= 9 => {
            let params = u16::from_le_bytes(bytes[3..5].try_into().ok()?);
            let seq = u16::from_le_bytes(bytes[7..9].try_into().ok()?);
            if seq & 15 != 0 {
                return None;
            }
            Some(Action::Add {
                token: bytes[2],
                tid: ((params >> 2) & 15) as u8,
                window: params >> 6,
                ssn: seq >> 4,
                timeout: u16::from_le_bytes(bytes[5..7].try_into().ok()?),
                immediate: params & 2 != 0,
                ext: addba_ext(&bytes[9..]),
            })
        }
        2 if bytes.len() == 6 => {
            let params = u16::from_le_bytes(bytes[2..4].try_into().ok()?);
            Some(Action::Delete {
                tid: (params >> 12) as u8,
                originator: params & (1 << 11) != 0,
            })
        }
        _ => None, // Firmware consumes responses for its own TX sessions.
    }
}

/// `ieee80211_retrieve_addba_ext_data`'s element walk: the ADDBA
/// Extension octet from the request's trailing elements (the last
/// one wins), or `None` when there is none or the elements do not
/// parse (an element running past the frame, or an ADDBA Extension
/// shorter than its one octet: `ieee802_11_parse_elems`'
/// `parse_error`, which mac80211 answers by ignoring the extension,
/// not the request).
fn addba_ext(mut ies: &[u8]) -> Option<u8> {
    let mut data = None;
    while !ies.is_empty() {
        let id = *ies.first()?;
        let len = usize::from(*ies.get(1)?);
        let rest = &ies[2..];
        let body = rest.get(..len)?;
        if id == ADDBA_EXT_ID {
            data = Some(*body.first()?);
        }
        ies = &rest[len..];
    }
    data
}

/// The ADDBA Response body. `ext` is the request's ADDBA Extension
/// octet for an HE/EHT peer (`Some`, even when the request carried
/// none: mac80211 appends the element to every HE response,
/// `ieee80211_add_addbaext`), or `None` for an HT/VHT peer. The
/// window's low 10 bits ride the parameter field and its bits above
/// that the extension element, so 1024 encodes as low 0 + ext 1.
/// No-Fragmentation is masked by the request's octet when it sent a
/// non-zero one.
pub fn add_response(
    token: u8,
    tid: u8,
    window: u16,
    timeout: u16,
    status: u16,
    ext: Option<u8>,
) -> Vec<u8> {
    let mut body = alloc::vec![3, 1, token, 0, 0, 0, 0, 0, 0];
    put16(&mut body, 3, status);
    // Clear A-MSDU support and require immediate BA.
    put16(
        &mut body,
        5,
        ((window & 0x3ff) << 6) | ((tid as u16) << 2) | 2,
    );
    put16(&mut body, 7, timeout);
    if let Some(requested) = ext {
        let mut data = ADDBA_EXT_NO_FRAG;
        if requested != 0 {
            data &= requested;
        }
        data |= ((window >> ADDBA_EXT_BUF_SHIFT) as u8) << 5;
        body.extend_from_slice(&[ADDBA_EXT_ID, 1, data]);
    }
    body
}
pub fn delete(tid: u8) -> [u8; 6] {
    let mut body = [3, 2, 0, 0, 39, 0]; // receiver teardown: timeout
    put16(&mut body, 2, (tid as u16) << 12);
    body
}
pub fn allocate(tid: u8, ssn: u16, window: u16) -> [u8; 16] {
    let mut body = [0; 16];
    put32(&mut body, 4, 1); // station 0
    body[8] = tid;
    put16(&mut body, 12, ssn);
    put16(&mut body, 14, window);
    body
}
pub fn remove(tid: u8) -> [u8; 16] {
    let mut body = [0; 16];
    put32(&mut body, 0, 2);
    put32(&mut body, 4, 1);
    put32(&mut body, 8, tid as u32);
    body
}

fn delta(a: u16, b: u16) -> u16 {
    a.wrapping_sub(b) & 0xfff
}

#[derive(Debug)]
pub struct Window {
    pub baid: u8,
    pub tid: u8,
    pub token: u8,
    pub timeout: u16,
    pub size: u16,
    pub start: u16,
    head: u16,
    slots: Vec<Option<Vec<u8>>>,
    last_rx: u64,
    hole_since: Option<u64>,
    retiring: bool,
    active: bool,
}
impl Window {
    pub fn new(
        baid: u8,
        tid: u8,
        token: u8,
        ssn: u16,
        size: u16,
        timeout: u16,
        now: u64,
    ) -> Result<Self, &'static str> {
        if baid >= 32 || tid >= MAX_TIDS as u8 || ssn >= 4096 || !(1..=MAX_WINDOW).contains(&size) {
            return Err("invalid RX BA session");
        }
        Ok(Self {
            baid,
            tid,
            token,
            timeout,
            size,
            start: ssn,
            head: ssn,
            // Index by the 12-bit sequence modulo a power-of-two
            // capacity covering the negotiated size, not modulo a
            // possibly non-power-of-two size (which aliases across
            // wrap). The capacity divides 4096, so a sequence keeps
            // its slot across the wrap, and storage stays proportional
            // to the admitted window rather than the EHT maximum.
            slots: (0..size.next_power_of_two()).map(|_| None).collect(),
            last_rx: now,
            hole_since: None,
            retiring: false,
            active: true,
        })
    }

    pub fn discard(&mut self) {
        self.slots.iter_mut().for_each(|entry| *entry = None);
        self.hole_since = None;
    }
    pub(super) fn reserve_retirement(&mut self) -> Result<(), &'static str> {
        if self.retiring {
            return Err("RX BAID removal has an uncertain native owner");
        }
        self.retiring = true;
        Ok(())
    }
    pub(super) fn uncertain(&self) -> bool {
        self.retiring || !self.active
    }
    pub(super) fn reserve_response(&mut self) {
        self.active = false;
    }
    pub(super) fn activate_response(&mut self, now: u64) -> Result<(), &'static str> {
        if self.retiring {
            return Err("RX BAID response cannot revive retirement");
        }
        if !self.active {
            self.last_rx = now;
            self.active = true;
        }
        Ok(())
    }

    pub fn expired(&self, now: u64) -> bool {
        self.active
            && !self.retiring
            && self.timeout != 0
            && now.wrapping_sub(self.last_rx)
                >= narf_time::wall::ns_to_cycles(u64::from(self.timeout) * 1_024_000)
    }

    fn advance(&mut self, end: u16, output: &mut Vec<Vec<u8>>) {
        let distance = delta(end, self.head);
        if distance >= 2048 {
            return;
        }
        for _ in 0..distance {
            let index = self.head as usize % self.slots.len();
            if let Some(frame) = self.slots[index].take() {
                output.push(frame);
            }
            self.head = (self.head + 1) & 0xfff;
        }
    }
    fn contiguous(&mut self, output: &mut Vec<Vec<u8>>) {
        for _ in 0..self.size {
            if self.slots[self.head as usize % self.slots.len()].is_none() {
                break;
            }
            self.advance((self.head + 1) & 0xfff, output);
        }
    }
    fn update_hole(&mut self, now: u64, previous_head: u16) {
        if self.slots.iter().all(Option::is_none) {
            self.hole_since = None;
        } else if self.hole_since.is_none() || previous_head != self.head {
            self.hole_since = Some(now);
        }
    }

    pub fn push(&mut self, bytes: &[u8], now: u64) -> Vec<Vec<u8>> {
        let mut output = Vec::new();
        if self.uncertain() {
            return output;
        }
        let Some(mpdu) = scan_api::mpdu(bytes) else {
            return output;
        };
        let frame = mpdu.frame;
        if frame.len() < 26
            || frame[0] != 0x88
            || frame[1] & 7 != 2
            || frame[4] & 1 != 0
            || frame[24] & 15 != self.tid
            || mpdu.amsdu
            || mpdu.reorder >> 31 != 0
            || ((mpdu.reorder >> 24) & 127) != self.baid as u32
        {
            return output;
        }
        let sn = u16::from_le_bytes(frame[22..24].try_into().unwrap()) >> 4;
        if sn != ((mpdu.reorder >> 12) & 4095) as u16 || delta(sn, self.head) >= 2048 {
            return output;
        }
        let old_head = self.head;
        if delta(sn, self.head) >= self.size {
            self.advance(sn.wrapping_sub(self.size - 1) & 4095, &mut output);
        }
        let index = sn as usize % self.slots.len();
        if self.slots[index].is_some() {
            return output;
        }
        self.slots[index] = Some(bytes.to_vec());
        self.last_rx = now;
        self.advance((mpdu.reorder & 4095) as u16, &mut output);
        self.contiguous(&mut output);
        self.update_hole(now, old_head);
        output
    }

    pub fn release(&mut self, nssn: u16, now: u64) -> Vec<Vec<u8>> {
        let mut output = Vec::new();
        if self.uncertain() {
            return output;
        }
        if nssn >= 4096 {
            return output;
        }
        let old = self.head;
        self.advance(nssn, &mut output);
        self.contiguous(&mut output);
        self.update_hole(now, old);
        output
    }

    /// Lost MPDUs cannot stall the data path indefinitely. Release the first
    /// buffered sequence and its contiguous successors after 100ms.
    pub fn tick(&mut self, now: u64) -> Vec<Vec<u8>> {
        if self.uncertain() {
            return Vec::new();
        }
        if self.hole_since.is_some_and(|since| {
            now.wrapping_sub(since) >= narf_time::wall::ns_to_cycles(100_000_000)
        }) {
            for offset in 0..self.size {
                let sn = (self.head + offset) & 4095;
                if self.slots[sn as usize % self.slots.len()].is_some() {
                    return self.release(sn, now);
                }
            }
        }
        Vec::new()
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "aggregation_tests.rs"]
mod tests;
