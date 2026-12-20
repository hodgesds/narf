// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/usb/host/xhci.h (GPL-2.0) — stream context layout
//   (SCT_FOR_TRB, stream_ring dequeue pointer + DCS).
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci.h
//   Original authors: Sarah Sharp; Mathias Nyman
// - drivers/usb/host/xhci-mem.c (GPL-2.0) —
//   xhci_alloc_stream_ctx / xhci_setup_streams array sizing.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci-mem.c
//   Original authors: Sarah Sharp; Mathias Nyman
// - drivers/usb/host/xhci-ring.c (GPL-2.0) — doorbell stream ID
//   placement (DB_STREAM).
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci-ring.c
//   Original authors: Sarah Sharp; Mathias Nyman
// Modified for NARF. Attribution updated 2026-12-14.

//! Bulk-stream context encode (#3747, UAS #833).
//!
//! The pure encode half of xHCI bulk streams — stream context
//! entry, array sizing, doorbell word, allocation plan. The live
//! half (Primary Stream Context Array allocation, per-stream
//! transfer rings, MaxPStreams in the Endpoint Context, stream
//! doorbells, per-stream completion ownership) lives in
//! `super::Xhci::configure_endpoints_streamed` and
//! `super::Xhci::begin_bulk_stream_in` / `_out`, which land
//! against these fixtures.
//!
//! Sizing: the Primary Stream Array holds `2^(MaxPStreams+1)`
//! entries and stream ID 0 is reserved, so usable IDs are
//! `1..entries`. A request for `tags` usable streams therefore
//! needs the smallest array with more than `tags` entries, as
//! Linux's `usb_alloc_streams` rounding does;
//! [`plan_stream_alloc`] is that reconciliation. `MaxPStreams`
//! 0 means "no streams" in the Endpoint Context, so a plan is
//! only valid with at least two usable tags (array of 4,
//! `MaxPStreams` 1).

/// Bytes per Primary Stream Context entry (xHCI 1.2 §6.2.4):
/// a 64-bit TR Dequeue Pointer word plus two reserved dwords.
pub const STREAM_CTX_BYTES: usize = 16;

/// Stream Context Type for a primary stream context pointing at
/// a transfer ring (Linux `SCT_FOR_TRB`): SCT value 1 in
/// bits [3:1] of the dequeue-pointer word.
pub const SCT_PRIMARY_TRB: u64 = 1 << 1;
/// Dequeue Cycle State, bit 0 of the dequeue-pointer word.
pub const STREAM_CTX_DCS: u64 = 1 << 0;

/// Endpoint Context dword 0 bit 15, LSA (Linear Stream Array):
/// set when the TR Dequeue Pointer references a Primary Stream
/// Context Array (Linux `EP_HAS_LSA`, xHCI 1.2 §6.2.3 Table 6-8).
pub const EP_CTX_LSA: u32 = 1 << 15;

/// Encode one Primary Stream Context entry: TR Dequeue Pointer
/// (16-byte aligned, low nibble replaced by SCT/DCS) in
/// dwords 0-1, reserved dwords zero. `None` for an unaligned
/// ring pointer, which the controller would fault on.
pub const fn stream_ctx_entry(ring_phys: u64, cycle: bool) -> Option<[u32; 4]> {
    if ring_phys & 0xF != 0 {
        return None;
    }
    let word = ring_phys | SCT_PRIMARY_TRB | if cycle { STREAM_CTX_DCS } else { 0 };
    Some([word as u32, (word >> 32) as u32, 0, 0])
}

/// Primary Stream Array entry count for an Endpoint Context
/// `MaxPStreams` value: `2^(MaxPStreams+1)` (xHCI 1.2 §6.2.3).
/// `MaxPStreams` is a 4-bit field; wider inputs clamp.
pub const fn stream_array_entries(max_pstreams: u8) -> u32 {
    let n = if max_pstreams > 15 { 15 } else { max_pstreams };
    1u32 << (n as u32 + 1)
}

/// Whether `stream_id` may be rung on an endpoint whose array
/// has `entries` contexts: ID 0 is reserved (it names the
/// endpoint's default ring / no stream), IDs at or past the
/// array size fault.
pub const fn stream_id_valid(stream_id: u32, entries: u32) -> bool {
    stream_id != 0 && stream_id < entries
}

/// Doorbell register word (xHCI 1.2 §5.6, Linux `DB_STREAM`):
/// DB Target (DCI) in bits [7:0], Stream ID in bits [31:16].
/// Stream 0 is every non-streamed ring, which is all of them
/// today.
pub const fn doorbell_word(dci: u32, stream_id: u32) -> u32 {
    (dci & 0xFF) | ((stream_id & 0xFFFF) << 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_ctx_entry_encodes_sct_and_dcs() {
        let e = stream_ctx_entry(0x1_0000, true).unwrap();
        assert_eq!(e, [0x1_0003, 0, 0, 0]);
        let e = stream_ctx_entry(0x2_0000_0000, false).unwrap();
        assert_eq!(e, [0x2, 0x2, 0, 0]);
        assert_eq!(stream_ctx_entry(0x1_0008, true), None);
    }

    #[test]
    fn array_sizing_and_id_validity() {
        assert_eq!(stream_array_entries(0), 2);
        assert_eq!(stream_array_entries(4), 32);
        assert_eq!(stream_array_entries(15), 65536);
        assert_eq!(stream_array_entries(200), 65536);
        assert!(!stream_id_valid(0, 32));
        assert!(stream_id_valid(1, 32));
        assert!(stream_id_valid(31, 32));
        assert!(!stream_id_valid(32, 32));
    }

    #[test]
    fn doorbell_word_places_stream_id() {
        assert_eq!(doorbell_word(3, 0), 3);
        assert_eq!(doorbell_word(3, 7), (7 << 16) | 3);
        assert_eq!(doorbell_word(0x1FF, 0x1_0007), (7 << 16) | 0xFF);
    }
}

// ── Stream array allocation plan (#3747 remainder) ──────────
//
// Reconciles the slice-1 negotiation with the array sizing
// note above: usable stream IDs are 1..entries, so a
// request for `tags` usable streams needs the smallest
// MaxPStreams whose array holds tags+1 entries (Linux
// `usb_alloc_streams` rounding), capped by the endpoint's
// MaxPSASize.

/// Allocation plan for one bulk endpoint's stream array.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StreamAllocPlan {
    /// Endpoint-context MaxPStreams field value.
    pub max_pstreams: u8,
    /// Primary Stream Context Array entries to allocate.
    pub entries: u32,
    /// Bytes to allocate for the array (16 B/entry).
    pub bytes: u32,
    /// Usable stream IDs: 1..=usable.
    pub usable: u32,
}

/// Plan an allocation for `tags` usable streams, capped by
/// `max_psa` (the HCCPARAMS1 MaxPSASize field, 0..=15).
/// `None` for fewer than two tags (a one-tag array would encode
/// `MaxPStreams` 0, which the Endpoint Context reads as "no
/// streams") or a controller with no stream support
/// (`max_psa == 0`).
pub fn plan_stream_alloc(tags: u32, max_psa: u8) -> Option<StreamAllocPlan> {
    if tags < 2 || max_psa == 0 {
        return None;
    }
    // Smallest entries = 2^(m+1) with entries > tags.
    let mut m: u8 = 0;
    while m < max_psa && (1u32 << (m + 1)) <= tags {
        m += 1;
    }
    let entries = 1u32 << (m + 1);
    if entries <= tags {
        // Request exceeds the controller cap: refuse rather
        // than hand out IDs the array cannot hold.
        return None;
    }
    Some(StreamAllocPlan {
        max_pstreams: m,
        entries,
        bytes: entries * STREAM_CTX_BYTES as u32,
        usable: entries - 1,
    })
}

/// Tag -> stream ID assignment: tags are 1-based and map
/// directly while within the usable range.
pub fn tag_stream_id(plan: &StreamAllocPlan, tag: u32) -> Option<u32> {
    (tag >= 1 && tag <= plan.usable).then_some(tag)
}

#[cfg(test)]
mod alloc_tests {
    use super::*;

    #[test]
    fn alloc_plan_reconciles_off_by_one() {
        // 31 tags fit MaxPStreams=4 (32 entries, IDs 1..=31).
        let p = plan_stream_alloc(31, 15).unwrap();
        assert_eq!((p.max_pstreams, p.entries, p.usable), (4, 32, 31));
        assert_eq!(p.bytes, 32 * 16);
        // 32 tags need the next size up.
        let p = plan_stream_alloc(32, 15).unwrap();
        assert_eq!((p.max_pstreams, p.entries), (5, 64));
        assert_eq!(tag_stream_id(&p, 32), Some(32));
        assert_eq!(tag_stream_id(&p, 64), None);
        assert_eq!(tag_stream_id(&p, 0), None);
        // Cap refusal and degenerate requests.
        assert!(plan_stream_alloc(64, 4).is_none());
        assert!(plan_stream_alloc(0, 15).is_none());
        // One tag would encode MaxPStreams 0 = no streams.
        assert!(plan_stream_alloc(1, 15).is_none());
        // Two tags take the smallest real array: 4 entries.
        let p = plan_stream_alloc(2, 15).unwrap();
        assert_eq!((p.max_pstreams, p.entries, p.usable), (1, 4, 3));
        assert!(plan_stream_alloc(4, 0).is_none());
    }
}
