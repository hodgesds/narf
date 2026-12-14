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

//! Bulk-stream context encode (#3747, UAS #833 slice 2 groundwork).
//!
//! Slice 1 negotiated the stream count (`uas::negotiate_streams`)
//! and named the Endpoint Context field
//! (`ep_context_max_pstreams_field`), but nothing can carry a
//! stream yet: no Primary Stream Context Array is allocated, the
//! endpoint context never carries MaxPStreams, and every doorbell
//! rings stream 0. This module is the pure encode half of slice
//! 2 — stream context entry, array sizing, doorbell word — so
//! the allocation/transport wiring has fixtures to land against.
//! No allocation or behaviour change here.
//!
//! Sizing note for the wiring slice: the Primary Stream Array
//! holds `2^(MaxPStreams+1)` entries and stream ID 0 is
//! reserved, so usable IDs are `1..entries`. The slice-1
//! negotiation speaks of `count` usable IDs `1..=count` with
//! `MaxPStreams = log2(count)-1`, i.e. `entries == count`; the
//! wiring slice must reconcile the off-by-one (request one more
//! stream than tags, as Linux's `usb_alloc_streams` rounding
//! does) before any ID is handed out.

/// Bytes per Primary Stream Context entry (xHCI 1.2 §6.2.4):
/// a 64-bit TR Dequeue Pointer word plus two reserved dwords.
pub const STREAM_CTX_BYTES: usize = 16;

/// Stream Context Type for a primary stream context pointing at
/// a transfer ring (Linux `SCT_FOR_TRB`): SCT value 1 in
/// bits [3:1] of the dequeue-pointer word.
pub const SCT_PRIMARY_TRB: u64 = 1 << 1;
/// Dequeue Cycle State, bit 0 of the dequeue-pointer word.
pub const STREAM_CTX_DCS: u64 = 1 << 0;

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
