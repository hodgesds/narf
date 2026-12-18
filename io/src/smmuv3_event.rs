// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Arm SMMUv3 event-queue record decode + drain accounting
//! (#4016 remainder).
//!
//! The stage-2 backend ([`crate::smmuv3`]) starts every STE as
//! valid+abort, so an unattached stream faults instead of
//! bypassing — but the event queue was not drained: faults
//! aborted the transaction and were counted by hardware, never
//! reported. This module is the reporting half: decode one
//! 32-byte event record (Arm SMMUv3 architecture, event record
//! format; Linux `arm-smmu-v3.h` EVT_* encodings) into a typed
//! fault, and account a producer/consumer drain window with
//! wrap, so the backend can log *which* stream faulted and why
//! instead of a silent abort.
//!
//! Scope, stated plainly: record decode + queue accounting
//! only. Programming EVTQ_BASE/PROD/CONS and the IRQ wiring
//! stay with the backend bring-up remainder, as do IORT
//! discovery, 2-level stream tables and stage-1.

/// Event record size in bytes (fixed by the architecture).
pub const EVENT_RECORD_SIZE: usize = 32;

/// Event IDs (SMMUv3 event record dword 0, bits 7:0).
pub mod evt {
    /// Bad stream ID.
    pub const F_BAD_STREAMID: u8 = 0x01;
    /// Stream table entry fetch fault.
    pub const F_STE_FETCH: u8 = 0x02;
    /// Bad STE.
    pub const F_BAD_STE: u8 = 0x03;
    /// Bad substream ID.
    pub const F_BAD_SUBSTREAMID: u8 = 0x04;
    /// Context descriptor fetch fault.
    pub const F_CD_FETCH: u8 = 0x05;
    /// Bad context descriptor.
    pub const F_BAD_CD: u8 = 0x06;
    /// Walk external abort.
    pub const F_WALK_EABT: u8 = 0x07;
    /// Translation fault.
    pub const F_TRANSLATION: u8 = 0x10;
    /// Address-size fault.
    pub const F_ADDR_SIZE: u8 = 0x11;
    /// Access fault.
    pub const F_ACCESS: u8 = 0x12;
    /// Permission fault.
    pub const F_PERMISSION: u8 = 0x13;
    /// TLB conflict.
    pub const F_TLB_CONFLICT: u8 = 0x20;
    /// Configuration cache conflict.
    pub const F_CFG_CONFLICT: u8 = 0x21;
}

/// One decoded event record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmmuEvent {
    /// Raw event ID (`evt::*`).
    pub id: u8,
    /// Stream ID that faulted.
    pub sid: u32,
    /// Substream ID, when the record carries one (SSID valid
    /// bit set); `None` otherwise.
    pub ssid: Option<u32>,
    /// Faulting input address, when the record carries one.
    pub input_addr: Option<u64>,
    /// Read (true) vs write (false) access, when recorded.
    pub read: Option<bool>,
}

impl SmmuEvent {
    /// Whether this is a configuration fault (bad STE/CD/stream)
    /// rather than a translation-path fault. Config faults mean
    /// kernel programming error; translation faults mean a
    /// device touched an unmapped IOVA (the blocking-domain
    /// case working as intended).
    pub fn is_config_fault(&self) -> bool {
        matches!(
            self.id,
            evt::F_BAD_STREAMID
                | evt::F_STE_FETCH
                | evt::F_BAD_STE
                | evt::F_BAD_SUBSTREAMID
                | evt::F_CD_FETCH
                | evt::F_BAD_CD
                | evt::F_TLB_CONFLICT
                | evt::F_CFG_CONFLICT
        )
    }

    /// Whether this is the expected abort of an unattached /
    /// blocked stream touching DMA it was never granted.
    pub fn is_blocked_dma(&self) -> bool {
        matches!(
            self.id,
            evt::F_TRANSLATION | evt::F_ADDR_SIZE | evt::F_ACCESS | evt::F_PERMISSION
        )
    }
}

/// Decode one 32-byte little-endian event record. `None` for a
/// short buffer or an all-zero record (queue padding / not yet
/// written by hardware — EVT_ID 0 is not a real event).
///
/// Layout (SMMUv3 event record): dword0 = EVT_ID[7:0] |
/// SID[63:32] in the second word half; the architecture packs
/// SID at bits 63:32 of the first 64-bit word, SSID at bits
/// 51:32 of the second word with SSV at bit 0 of that word's
/// high half flags, input address in the third word, and
/// RnW at bit 60 of the second word. Only fields with a
/// validity story are surfaced; reserved bits are ignored,
/// never trusted.
pub fn decode_event(record: &[u8]) -> Option<SmmuEvent> {
    if record.len() < EVENT_RECORD_SIZE {
        return None;
    }
    let word = |i: usize| -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&record[i * 8..i * 8 + 8]);
        u64::from_le_bytes(bytes)
    };
    let w0 = word(0);
    let id = (w0 & 0xff) as u8;
    if id == 0 {
        return None;
    }
    let sid = (w0 >> 32) as u32;
    let w1 = word(1);
    // SSV (substream valid) is bit 0 of the flags field in
    // word 1's low half in the Linux encoding (EVTQ_1_SSV).
    let ssid = if w1 & 1 != 0 {
        Some(((w1 >> 32) & 0x000f_ffff) as u32)
    } else {
        None
    };
    let w2 = word(2);
    let input_addr = if matches!(
        id,
        evt::F_TRANSLATION
            | evt::F_ADDR_SIZE
            | evt::F_ACCESS
            | evt::F_PERMISSION
            | evt::F_WALK_EABT
    ) {
        Some(w2)
    } else {
        None
    };
    // RnW: bit 60 of word 1 (EVTQ_1_RnW) for translation-path
    // events.
    let read = if input_addr.is_some() {
        Some(w1 & (1 << 60) != 0)
    } else {
        None
    };
    Some(SmmuEvent {
        id,
        sid,
        ssid,
        input_addr,
        read,
    })
}

/// Event-queue drain accounting: given producer and consumer
/// indices (each `log2_size + 1` bits wide, top bit is the
/// wrap flag, per the architecture), how many records are
/// pending and what the consumer becomes after draining them.
/// Returns `None` when the indices claim more pending records
/// than the queue can hold (overflow / corrupt indices — the
/// caller must resync, not drain garbage).
pub fn drain_window(prod: u32, cons: u32, log2_size: u32) -> Option<DrainWindow> {
    if log2_size == 0 || log2_size > 19 {
        return None;
    }
    let size = 1u32 << log2_size;
    let mask = (size << 1) - 1;
    let prod = prod & mask;
    let cons = cons & mask;
    let pending = prod.wrapping_sub(cons) & mask;
    if pending > size {
        return None;
    }
    Some(DrainWindow {
        pending,
        next_cons: prod,
        start_index: cons & (size - 1),
    })
}

/// Result of [`drain_window`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrainWindow {
    /// Records to decode, oldest first.
    pub pending: u32,
    /// Consumer index to write back after draining.
    pub next_cons: u32,
    /// Queue slot of the oldest pending record.
    pub start_index: u32,
}

/// Running fault accounting for the boot log / sysfs: config
/// faults (kernel bug) counted apart from blocked DMA
/// (isolation working).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FaultLedger {
    /// Configuration faults seen.
    pub config_faults: u64,
    /// Blocked-DMA aborts seen.
    pub blocked_dma: u64,
    /// Other events seen.
    pub other: u64,
    /// SID of the most recent fault, for the log line.
    pub last_sid: Option<u32>,
}

impl FaultLedger {
    /// Record one decoded event.
    pub fn record(&mut self, event: &SmmuEvent) {
        if event.is_config_fault() {
            self.config_faults += 1;
        } else if event.is_blocked_dma() {
            self.blocked_dma += 1;
        } else {
            self.other += 1;
        }
        self.last_sid = Some(event.sid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: u8, sid: u32, w1: u64, addr: u64) -> [u8; 32] {
        let mut r = [0u8; 32];
        let w0 = u64::from(id) | (u64::from(sid) << 32);
        r[0..8].copy_from_slice(&w0.to_le_bytes());
        r[8..16].copy_from_slice(&w1.to_le_bytes());
        r[16..24].copy_from_slice(&addr.to_le_bytes());
        r
    }

    #[test]
    fn translation_fault_decodes_sid_addr_direction() {
        let r = record(evt::F_TRANSLATION, 0x42, 1 << 60, 0xdead_0000);
        let e = decode_event(&r).unwrap();
        assert_eq!(e.sid, 0x42);
        assert_eq!(e.input_addr, Some(0xdead_0000));
        assert_eq!(e.read, Some(true));
        assert!(e.is_blocked_dma());
        assert!(!e.is_config_fault());
    }

    #[test]
    fn bad_ste_is_config_fault_without_addr() {
        let r = record(evt::F_BAD_STE, 7, 0, 0x1234);
        let e = decode_event(&r).unwrap();
        assert!(e.is_config_fault());
        assert_eq!(e.input_addr, None);
    }

    #[test]
    fn zero_and_short_records_are_not_events() {
        assert_eq!(decode_event(&[0u8; 32]), None);
        assert_eq!(decode_event(&[1u8; 8]), None);
    }

    #[test]
    fn drain_window_wraps_and_refuses_overflow() {
        // log2_size 4 => 16 slots, indices 5 bits with wrap bit.
        let w = drain_window(0b1_0010, 0b0_1110, 4).unwrap();
        assert_eq!(w.pending, 4);
        assert_eq!(w.start_index, 14);
        assert_eq!(w.next_cons, 0b1_0010);
        // Producer a full queue + 1 ahead of consumer: corrupt.
        assert_eq!(drain_window(17, 0, 4), None);
        assert_eq!(drain_window(0, 0, 0), None);
    }

    #[test]
    fn ledger_separates_kernel_bug_from_isolation() {
        let mut ledger = FaultLedger::default();
        ledger.record(&decode_event(&record(evt::F_BAD_STE, 1, 0, 0)).unwrap());
        ledger.record(&decode_event(&record(evt::F_PERMISSION, 2, 0, 0x1000)).unwrap());
        assert_eq!(ledger.config_faults, 1);
        assert_eq!(ledger.blocked_dma, 1);
        assert_eq!(ledger.last_sid, Some(2));
    }
}
