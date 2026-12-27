// SPDX-License-Identifier: GPL-2.0-only
// Copyright(c) 2013 - 2021 Intel Corporation.
// Linux sources for portions of this file:
// - drivers/net/ethernet/intel/i40e/i40e_type.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/i40e/i40e_type.h
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/i40e/i40e_main.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/i40e/i40e_main.c
//   Original authors: Intel Corporation
// - drivers/net/ethernet/intel/i40e/i40e_common.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/ethernet/intel/i40e/i40e_common.c
//   Original authors: Intel Corporation
// Modified for NARF. Attribution updated 2026-12-04.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! i40e TX/RX rings — descriptor formats, queue contexts, and the
//! data path.
//!
//! ## Reference
//!
//! The implementation uses these Linux v7.3-rc4 sources.
//!
//! - `i40e_type.h` — `struct i40e_tx_desc`,
//!   `union i40e_16byte_rx_desc`, the `I40E_TX_DESC_CMD_*` /
//!   `I40E_TXD_QW1_*` / `I40E_RXD_QW1_*` bit positions.
//! - `i40e_main.c` — `i40e_configure_tx_ring`,
//!   `i40e_configure_rx_ring`, `i40e_control_tx_q`,
//!   `i40e_control_rx_q`.
//! - `i40e_common.c` — `i40e_pre_tx_queue_cfg`.
//!
//! ## Two things that bite
//!
//! **The context `base` is in 128-byte units.** Both
//! `i40e_configure_tx_ring` and `i40e_configure_rx_ring` store
//! `ring->dma / 128`, not the physical address. Writing the raw
//! address into a 57-bit field looks plausible and points the device
//! 128× too far into memory.
//!
//! **RX `dbuff` is in 128-byte units too**, via
//! `I40E_RXQ_CTX_DBUFF_SHIFT`. A 9728-byte buffer is `dbuff = 76`.
//!
//! ## Head writeback
//!
//! TX completion is reported by **head writeback**, not by a
//! per-descriptor done bit: the device DMAs its current head index
//! into a driver-supplied address. Linux puts that address
//! immediately after the ring (`ring->dma + count * sizeof(desc)`)
//! and this does the same, allocating the ring one descriptor longer
//! so the writeback word has somewhere to land. A descriptor is
//! complete once head has advanced past it.

use super::dma_barrier;
use narf_net::{RxMeta, TxMeta};

use narf_bus::MmioRegion;
use narf_io::{alloc_coherent, DmaBuffer};
use narf_lib::id::DomainId;

use super::hmc::{
    ctx_field, write_ctx_field, LanHmc, OBJ_SIZE_RXQ, OBJ_SIZE_TXQ, RXQ_CTX_FIELDS, TXQ_CTX_FIELDS,
};
use super::I40eError;

// ── Ring geometry ───────────────────────────────────────────────────

/// Descriptors per ring. The datasheet requires a multiple of 32 and
/// at least 64 (`I40E_MIN_NUM_DESCRIPTORS`,
/// `I40E_REQ_DESCRIPTOR_MULTIPLE`); `qlen` is 13 bits so the ceiling
/// is 8160.
pub const RING_LEN: u16 = 64;
/// Both descriptor formats this driver uses are 16 bytes: the TX data
/// descriptor, and the RX descriptor with `dsize = 0`.
pub const DESC_BYTES: u64 = 16;
/// Ring bytes, plus one descriptor's worth of slack for the TX
/// head-writeback word.
pub const RING_BYTES: u64 = RING_LEN as u64 * DESC_BYTES + DESC_BYTES;
/// RX buffer size per descriptor. Fixed at the family's max frame
/// (issue #802): 9728 covers the 9728-byte max RX frame, so an MTU
/// change never reallocates — it only restarts the rings around a
/// new RX context `rxmax`.
pub const RX_BUF_BYTES: usize = super::mtu::RX_BUF_BYTES;
/// Normal MTU TX copy-buffer size. Frames larger than this use the bounded
/// large/TSO cache below. Fixed at the family's max frame (issue
/// #802): 9728 covers the 9724-byte max TX frame, so a jumbo frame
/// takes the 64-deep small cache instead of starving the 4-deep
/// large cache.
const TX_SMALL_BUF_BYTES: usize = super::mtu::TX_BUF_BYTES;
/// Shortest frame the device transmits correctly (Linux
/// `I40E_MIN_TX_LEN`, `i40e_txrx.h`): `i40e_lan_xmit_frame` pads
/// anything shorter with `skb_put_padto` ("hardware can't handle
/// really short frames, hardware padding works beyond this point").
pub const MIN_TX_LEN: usize = 17;
/// Number of maximum-sized TSO packets that can be in flight on one 64-entry
/// ring: a 64 KiB packet consumes sixteen data descriptors plus, at most, one
/// context descriptor, so three fit before the mandatory one-slot gap. Four
/// gives one spare without using unbounded memory.
const TX_LARGE_POOL_LEN: usize = 4;
/// Largest frame the RX queue accepts at the 1500 default (`rxmax`
/// = MTU + 22). The live value is `QueuePair::rx_max_frame`,
/// which `set_mtu` moves; this constant is the probe-time default
/// (and the value the context-packing fixture pins).
pub const RX_MAX_FRAME: u16 = 1522;
/// `I40E_RXQ_CTX_DBUFF_SHIFT` — `dbuff` counts 128-byte units.
pub const RXQ_CTX_DBUFF_SHIFT: u32 = 7;

/// Initial `QRX_TAIL`.
///
/// The device owns the descriptors in `[head, tail)`, so `tail` names
/// the first slot it may **not** touch. With `head` at 0 after reset,
/// handing over every descriptor would need `tail == RING_LEN`, which
/// is not a legal index — and `tail == head` reads as an empty ring,
/// not a full one. So one slot is always held back, exactly as
/// Linux's `i40e_alloc_rx_buffers` does by arming
/// `I40E_DESC_UNUSED()` = `count - 1` descriptors and leaving
/// `next_to_use` (and therefore the tail) at `count - 1`.
pub const RX_TAIL_INIT: u16 = RING_LEN - 1;
/// The context `base` field counts 128-byte units.
pub const CTX_BASE_UNIT: u64 = 128;

// ── TX descriptor (i40e_type.h) ─────────────────────────────────────

/// `I40E_TXD_QW1_DTYPE` occupies the low 4 bits of qword 1.
pub const TXD_QW1_DTYPE_SHIFT: u32 = 0;
/// `I40E_TX_DESC_DTYPE_DATA`.
pub const TX_DESC_DTYPE_DATA: u64 = 0x0;
/// `I40E_TX_DESC_DTYPE_DESC_DONE`.
pub const TX_DESC_DTYPE_DESC_DONE: u64 = 0xF;
/// `I40E_TXD_QW1_CMD_SHIFT`.
pub const TXD_QW1_CMD_SHIFT: u32 = 4;
/// `I40E_TXD_QW1_OFFSET_SHIFT`.
pub const TXD_QW1_OFFSET_SHIFT: u32 = 16;
/// `I40E_TXD_QW1_TX_BUF_SZ_SHIFT`.
pub const TXD_QW1_TX_BUF_SZ_SHIFT: u32 = 34;
/// `I40E_TXD_QW1_L2TAG1_SHIFT`.
pub const TXD_QW1_L2TAG1_SHIFT: u32 = 48;

/// `I40E_TX_DESC_CMD_EOP` — end of packet.
pub const TX_DESC_CMD_EOP: u64 = 0x0001;
/// `I40E_TX_DESC_CMD_RS` — report status.
pub const TX_DESC_CMD_RS: u64 = 0x0002;
/// `I40E_TX_DESC_CMD_ICRC` — insert CRC.
pub const TX_DESC_CMD_ICRC: u64 = 0x0004;

/// Build a single-buffer TX data descriptor.
///
/// Returns `(buffer_addr, cmd_type_offset_bsz)`, both little-endian
/// qwords.
pub const fn build_tx_desc(phys: u64, len: u16) -> (u64, u64) {
    let cmd = TX_DESC_CMD_EOP | TX_DESC_CMD_RS | TX_DESC_CMD_ICRC;
    let qw1 = (TX_DESC_DTYPE_DATA << TXD_QW1_DTYPE_SHIFT)
        | (cmd << TXD_QW1_CMD_SHIFT)
        | ((len as u64) << TXD_QW1_TX_BUF_SZ_SHIFT);
    (phys, qw1)
}

// ── RX descriptor (i40e_type.h) ─────────────────────────────────────

/// `I40E_RX_DESC_STATUS_DD_SHIFT` — descriptor done.
pub const RX_DESC_STATUS_DD_SHIFT: u32 = 0;
/// `I40E_RX_DESC_STATUS_EOF_SHIFT` — end of frame.
pub const RX_DESC_STATUS_EOF_SHIFT: u32 = 1;
/// `I40E_RXD_QW1_STATUS_SHIFT`.
pub const RXD_QW1_STATUS_SHIFT: u32 = 0;
/// `I40E_RXD_QW1_ERROR_SHIFT`.
pub const RXD_QW1_ERROR_SHIFT: u32 = 19;
/// `I40E_RXD_QW1_ERROR_MASK`, after shifting down.
pub const RXD_QW1_ERROR_MASK: u64 = 0xFF;
/// `I40E_RXD_QW1_LENGTH_PBUF_SHIFT`.
pub const RXD_QW1_LENGTH_PBUF_SHIFT: u32 = 38;
/// `I40E_RXD_QW1_LENGTH_PBUF_MASK`, after shifting down.
pub const RXD_QW1_LENGTH_PBUF_MASK: u64 = 0x3FFF;

/// `true` when firmware has written this descriptor back.
pub const fn rx_desc_done(status_error_len: u64) -> bool {
    (status_error_len >> RXD_QW1_STATUS_SHIFT) & (1 << RX_DESC_STATUS_DD_SHIFT) != 0
}

/// `true` when this descriptor holds the end of a frame.
pub const fn rx_desc_eof(status_error_len: u64) -> bool {
    (status_error_len >> RXD_QW1_STATUS_SHIFT) & (1 << RX_DESC_STATUS_EOF_SHIFT) != 0
}

/// Payload length from an RX writeback.
pub const fn rx_desc_len(status_error_len: u64) -> u16 {
    ((status_error_len >> RXD_QW1_LENGTH_PBUF_SHIFT) & RXD_QW1_LENGTH_PBUF_MASK) as u16
}

/// Raw RX error bits. Frame/parser errors require a drop; checksum errors
/// clear verification metadata so software can decide whether to accept.
pub const fn rx_desc_errors(status_error_len: u64) -> u8 {
    ((status_error_len >> RXD_QW1_ERROR_SHIFT) & RXD_QW1_ERROR_MASK) as u8
}

// ── Queue registers (i40e_register.h) ───────────────────────────────

/// `I40E_QTX_ENA(q)`.
pub const fn reg_qtx_ena(q: u16) -> u64 {
    0x0010_0000 + (q as u64) * 4
}
/// `I40E_QTX_TAIL(q)`.
pub const fn reg_qtx_tail(q: u16) -> u64 {
    0x0010_8000 + (q as u64) * 4
}
/// `I40E_QTX_HEAD(q)`.
pub const fn reg_qtx_head(q: u16) -> u64 {
    0x000E_4000 + (q as u64) * 4
}
/// `I40E_QTX_CTL(q)`.
pub const fn reg_qtx_ctl(q: u16) -> u64 {
    0x0010_4000 + (q as u64) * 4
}
/// `I40E_QRX_ENA(q)`.
pub const fn reg_qrx_ena(q: u16) -> u64 {
    0x0012_0000 + (q as u64) * 4
}
/// `I40E_QRX_TAIL(q)`.
pub const fn reg_qrx_tail(q: u16) -> u64 {
    0x0012_8000 + (q as u64) * 4
}
/// `I40E_GLLAN_TXPRE_QDIS(block)`.
pub const fn reg_gllan_txpre_qdis(block: u32) -> u64 {
    0x000E_6500 + (block as u64) * 4
}
/// `I40E_PFLAN_QALLOC`.
pub const REG_PFLAN_QALLOC: u64 = 0x001C_0400;

/// `QENA_REQ` — the driver's request bit.
pub const QENA_REQ: u32 = 1 << 0;
/// `QENA_STAT` — the device's acknowledgement bit. Note it is bit
/// **2**, not bit 1: polling the wrong bit makes every enable look
/// like it timed out.
pub const QENA_STAT: u32 = 1 << 2;

/// `I40E_QTX_CTL_PF_QUEUE` — this queue belongs to a PF.
pub const QTX_CTL_PF_QUEUE: u32 = 0x2;
/// `I40E_QTX_CTL_PF_INDX_SHIFT`.
pub const QTX_CTL_PF_INDX_SHIFT: u32 = 2;
/// `I40E_QTX_CTL_PF_INDX_MASK`, before shifting.
pub const QTX_CTL_PF_INDX_MASK: u32 = 0xF;

/// `GLLAN_TXPRE_QDIS_QINDX_MASK`.
pub const TXPRE_QDIS_QINDX_MASK: u32 = 0x7FF;
/// `GLLAN_TXPRE_QDIS_SET_QDIS`.
pub const TXPRE_QDIS_SET_QDIS: u32 = 1 << 30;
/// `GLLAN_TXPRE_QDIS_CLEAR_QDIS`.
pub const TXPRE_QDIS_CLEAR_QDIS: u32 = 1 << 31;

/// `PFLAN_QALLOC_FIRSTQ_MASK`.
pub const PFLAN_QALLOC_FIRSTQ_MASK: u32 = 0x7FF;
/// `PFLAN_QALLOC_LASTQ_SHIFT`.
pub const PFLAN_QALLOC_LASTQ_SHIFT: u32 = 16;

/// Decode `PFLAN_QALLOC` into the PF's `(first, last)` absolute queue
/// indices, inclusive.
pub const fn decode_qalloc(qalloc: u32) -> (u16, u16) {
    (
        (qalloc & PFLAN_QALLOC_FIRSTQ_MASK) as u16,
        ((qalloc >> PFLAN_QALLOC_LASTQ_SHIFT) & PFLAN_QALLOC_FIRSTQ_MASK) as u16,
    )
}

/// Budget for `QENA_STAT` to follow `QENA_REQ`. Linux polls 50 times
/// at ~1 ms (`I40E_QTX_ENA_WAIT_COUNT`).
pub const QUEUE_ENA_TIMEOUT_MS: u64 = 60;

// ── Queue contexts ──────────────────────────────────────────────────

/// Everything needed to pack a TX queue context.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TxQueueContext {
    /// Ring physical base, in bytes. Packed as `/ 128`.
    pub ring_phys: u64,
    /// Descriptors in the ring.
    pub qlen: u16,
    /// Head-writeback target, in bytes. Packed whole.
    pub head_wb_phys: u64,
    /// `qs_handle[tc]` from the VSI context — the arbitration queue
    /// set the scheduler services this queue from.
    pub rdylist: u16,
}

/// Pack a TX queue context into its 128 bytes.
pub fn pack_tx_context(cfg: TxQueueContext) -> [u8; OBJ_SIZE_TXQ as usize] {
    let mut ctx = [0u8; OBJ_SIZE_TXQ as usize];
    let set = |ctx: &mut [u8], name: &str, v: u64| {
        if let Some(f) = ctx_field(TXQ_CTX_FIELDS, name) {
            write_ctx_field(ctx, f, v);
        }
    };
    // `new_context = 1` tells firmware this is a fresh context rather
    // than a resumed one.
    set(&mut ctx, "new_context", 1);
    set(&mut ctx, "base", cfg.ring_phys / CTX_BASE_UNIT);
    set(&mut ctx, "qlen", cfg.qlen as u64);
    set(&mut ctx, "head_wb_ena", 1);
    set(&mut ctx, "head_wb_addr", cfg.head_wb_phys);
    set(&mut ctx, "rdylist", cfg.rdylist as u64);
    set(&mut ctx, "rdylist_act", 0);
    ctx
}

/// Everything needed to pack an RX queue context.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RxQueueContext {
    /// Ring physical base, in bytes. Packed as `/ 128`.
    pub ring_phys: u64,
    /// Descriptors in the ring.
    pub qlen: u16,
    /// Per-descriptor data buffer size, in bytes. Packed as `/ 128`.
    pub buf_bytes: u16,
    /// Largest frame to accept.
    pub max_frame: u16,
}

/// Pack an RX queue context into its 32 bytes.
pub fn pack_rx_context(cfg: RxQueueContext) -> [u8; OBJ_SIZE_RXQ as usize] {
    let mut ctx = [0u8; OBJ_SIZE_RXQ as usize];
    let set = |ctx: &mut [u8], name: &str, v: u64| {
        if let Some(f) = ctx_field(RXQ_CTX_FIELDS, name) {
            write_ctx_field(ctx, f, v);
        }
    };
    set(&mut ctx, "base", cfg.ring_phys / CTX_BASE_UNIT);
    set(&mut ctx, "qlen", cfg.qlen as u64);
    set(
        &mut ctx,
        "dbuff",
        (cfg.buf_bytes as u64) >> RXQ_CTX_DBUFF_SHIFT,
    );
    // hbuff stays 0: header split is off, so there is no header
    // buffer to size.
    // dtype 0 = no header split; dsize 0 = 16-byte descriptors.
    set(&mut ctx, "crcstrip", 1);
    set(&mut ctx, "l2tsel", 1);
    set(&mut ctx, "rxmax", cfg.max_frame as u64);
    // The datasheet requires lrxqthresh >= 1 on every stepping past
    // A0, and prefena set at init.
    set(&mut ctx, "lrxqthresh", 1);
    set(&mut ctx, "prefena", 1);
    ctx
}

// ── Live rings ──────────────────────────────────────────────────────

/// A configured and enabled TX/RX queue pair.
#[derive(Debug)]
pub struct QueuePair {
    dma_device: narf_io::DmaDevice,
    /// PF-relative queue index.
    pub pf_q: u16,
    tx_ring: DmaBuffer,
    /// DMA buffers currently owned by hardware, tagged so completion knows
    /// whether the buffer belongs to this queue's preallocated copy cache or
    /// to a zero-copy caller.
    tx_bufs: alloc::vec::Vec<Option<TxBuffer>>,
    /// Queue-local normal-MTU copy buffers. `QueuePair` itself is held under
    /// one queue lock, so pop/push uses no allocator and no extra shared lock.
    tx_small_free: alloc::vec::Vec<DmaBuffer>,
    /// Queue-local 64 KiB buffers for TSO and other large packets. Kept
    /// separate from the MTU cache so a burst of TSO traffic cannot starve
    /// normal packets or strand 64 KiB behind every small frame.
    tx_large_free: alloc::vec::Vec<DmaBuffer>,
    tx_clean: u16,
    tx_completed: u64,
    /// Next TX descriptor to fill.
    tx_next: u16,
    rx_ring: DmaBuffer,
    rx_bufs: alloc::vec::Vec<DmaBuffer>,
    /// Largest frame the RX queue accepts (`rxmax` in the queue
    /// context), issue #802. Probe default `RX_MAX_FRAME` (1522);
    /// `set_mtu` moves it via `restart_with_rx_frame`, and
    /// `configure` re-applies it — so a recovery rebuild preserves
    /// the programmed MTU instead of shrinking back to 1500.
    rx_max_frame: u16,
    /// Next RX descriptor to inspect.
    rx_next: u16,
    rx_discard: bool,
}

/// Ownership provenance for a TX buffer while the device may DMA from it.
/// Only copy-path buffers were drawn from a queue-local cache; a zero-copy
/// caller retains its own allocation policy and is dropped after completion.
#[derive(Debug)]
struct TxBuffer {
    buf: DmaBuffer,
    cache: TxCache,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TxCache {
    Small,
    Large,
    External,
}

impl QueuePair {
    /// Discard descriptors only after a confirmed PF reset has stopped DMA.
    /// Returns the number of submitted packets whose completion was lost.
    ///
    /// # Safety
    /// The caller owns the PF exclusively and has observed completed reset.
    pub(super) unsafe fn reset_after_quiesce(&mut self) -> u64 {
        let mut dropped = 0;
        for slot in 0..self.tx_bufs.len() {
            if let Some(buffer) = self.tx_bufs[slot].take() {
                dropped += 1;
                self.recycle_tx(buffer);
            }
        }
        self.tx_next = 0;
        self.tx_clean = 0;
        self.tx_completed = 0;
        self.rx_next = 0;
        self.rx_discard = false;
        self.zero_rings();
        self.arm_rx_descriptors();
        dropped
    }

    /// Allocate both rings and their buffers.
    pub fn alloc(dma_device: narf_io::DmaDevice, pf_q: u16) -> Result<Self, I40eError> {
        let tx_ring = dma_device
            .alloc_coherent(RING_BYTES as usize, DomainId::DRIVER_0)
            .map_err(|_| I40eError::NoMemory)?;
        let rx_ring = dma_device
            .alloc_coherent(RING_BYTES as usize, DomainId::DRIVER_0)
            .map_err(|_| I40eError::NoMemory)?;
        // The context `base` is stored in 128-byte units, so a ring
        // that is not 128-byte aligned cannot be described at all.
        if tx_ring.dma_addr().raw() % CTX_BASE_UNIT != 0
            || rx_ring.dma_addr().raw() % CTX_BASE_UNIT != 0
        {
            return Err(I40eError::NoMemory);
        }

        let mut tx_bufs = alloc::vec::Vec::with_capacity(RING_LEN as usize);
        let mut rx_bufs = alloc::vec::Vec::with_capacity(RING_LEN as usize);
        for _ in 0..RING_LEN {
            tx_bufs.push(None);
            rx_bufs.push(
                dma_device
                    .alloc_coherent(RX_BUF_BYTES, DomainId::DRIVER_0)
                    .map_err(|_| I40eError::NoMemory)?,
            );
        }

        // Allocate the queue-local copy caches before the queue is enabled.
        // The normal path gets one max-frame (9728-byte) buffer per TX
        // descriptor (issue #802); four 64 KiB
        // buffers cover the maximum concurrent TSO packets that a 64-entry
        // ring can describe. `submit` only pops/pushes these vectors.
        let mut tx_small_free = alloc::vec::Vec::with_capacity(RING_LEN as usize);
        for _ in 0..RING_LEN {
            tx_small_free.push(
                dma_device
                    .alloc_coherent(TX_SMALL_BUF_BYTES, DomainId::DRIVER_0)
                    .map_err(|_| I40eError::NoMemory)?,
            );
        }
        let mut tx_large_free = alloc::vec::Vec::with_capacity(TX_LARGE_POOL_LEN);
        for _ in 0..TX_LARGE_POOL_LEN {
            tx_large_free.push(
                dma_device
                    .alloc_coherent(super::offload::MAX_TSO_BYTES, DomainId::DRIVER_0)
                    .map_err(|_| I40eError::NoMemory)?,
            );
        }

        let pair = Self {
            dma_device,
            pf_q,
            tx_ring,
            tx_bufs,
            tx_small_free,
            tx_large_free,
            tx_next: 0,
            tx_clean: 0,
            tx_completed: 0,
            rx_ring,
            rx_bufs,
            rx_max_frame: RX_MAX_FRAME,
            rx_next: 0,
            rx_discard: false,
        };
        pair.zero_rings();
        pair.arm_rx_descriptors();
        Ok(pair)
    }

    fn zero_rings(&self) {
        for i in 0..RING_BYTES {
            // SAFETY: both rings are identity-mapped DMA buffers of
            // `RING_BYTES` and `i < RING_BYTES`.
            unsafe {
                core::ptr::write_volatile(self.tx_ring.cpu_mut_ptr_at::<u8>(i), 0);
                core::ptr::write_volatile(self.rx_ring.cpu_mut_ptr_at::<u8>(i), 0);
            }
        }
    }

    /// Point every RX descriptor at its buffer. In the read format a
    /// descriptor is just `(pkt_addr, hdr_addr)`; `hdr_addr` stays 0
    /// because header split is off.
    fn arm_rx_descriptors(&self) {
        for i in 0..RING_LEN {
            let phys = self.rx_bufs[i as usize].dma_addr().raw();
            let off = i as u64 * DESC_BYTES;
            // SAFETY: `off + 16 <= RING_BYTES`; the ring is an
            // identity-mapped DMA buffer.
            unsafe {
                core::ptr::write_volatile(self.rx_ring.cpu_mut_ptr_at::<u64>(off), phys);
                core::ptr::write_volatile(self.rx_ring.cpu_mut_ptr_at::<u64>(off + 8), 0);
            }
        }
    }

    /// Physical base of the TX ring.
    pub fn tx_ring_phys(&self) -> u64 {
        self.tx_ring.dma_addr().raw()
    }

    /// Physical base of the RX ring.
    pub fn rx_ring_phys(&self) -> u64 {
        self.rx_ring.dma_addr().raw()
    }

    /// Head-writeback address: the slot just past the last
    /// descriptor, which is why the ring is allocated one descriptor
    /// longer than `RING_LEN`.
    pub fn tx_head_wb_phys(&self) -> u64 {
        self.tx_ring.dma_addr().raw() + RING_LEN as u64 * DESC_BYTES
    }

    /// Read the head index the device wrote back.
    pub fn tx_head(&self) -> u32 {
        let off = RING_LEN as u64 * DESC_BYTES;
        // SAFETY: the writeback slot is inside the ring allocation.
        unsafe { core::ptr::read_volatile(self.tx_ring.cpu_ptr_at::<u32>(off)) }
    }

    /// Install both queue contexts into the HMC and associate the TX
    /// queue with this PF.
    ///
    /// # Safety
    /// `csr` must be this PF's mapped BAR0.
    pub unsafe fn configure(
        &self,
        csr: &MmioRegion,
        hmc: &LanHmc,
        queue_index: u32,
        pf_id: u8,
        rdylist: u16,
    ) -> Result<(), I40eError> {
        let tx_ctx = pack_tx_context(TxQueueContext {
            ring_phys: self.tx_ring_phys(),
            qlen: RING_LEN,
            head_wb_phys: self.tx_head_wb_phys(),
            rdylist,
        });
        hmc.set_tx_context(queue_index, &tx_ctx)?;

        let rx_ctx = pack_rx_context(RxQueueContext {
            ring_phys: self.rx_ring_phys(),
            qlen: RING_LEN,
            buf_bytes: RX_BUF_BYTES as u16,
            max_frame: self.rx_max_frame,
        });
        hmc.set_rx_context(queue_index, &rx_ctx)?;

        // `i40e_configure_tx_ring`'s tail: associate the queue with
        // this PCI function.
        let qtx_ctl =
            QTX_CTL_PF_QUEUE | ((pf_id as u32 & QTX_CTL_PF_INDX_MASK) << QTX_CTL_PF_INDX_SHIFT);
        // SAFETY: caller-asserted mapped CSR window.
        unsafe {
            csr.write32(reg_qtx_ctl(self.pf_q), qtx_ctl);
            // Clear both tails before the queues are enabled.
            csr.write32(reg_qtx_tail(self.pf_q), 0);
            csr.write32(reg_qrx_tail(self.pf_q), 0);
        }
        dma_barrier();
        Ok(())
    }

    /// Restart both rings around a new RX frame limit (`rxmax`,
    /// issue #802), as an MTU change must. Linux `i40e_change_mtu`
    /// runs `i40e_vsi_reinit_locked`: `i40e_down` stops the rings and
    /// `i40e_clean_tx_ring` / `i40e_clean_rx_ring` drop in-flight
    /// buffers, clear the descriptors and zero `next_to_use` /
    /// `next_to_clean`; `i40e_up` then writes fresh queue contexts
    /// (`i40e_configure_tx_ring` / `i40e_configure_rx_ring`, head 0,
    /// tails 0) and re-enables. Re-enabling with the old software
    /// cursors instead would start the device at descriptor 0
    /// (`enable` writes `QTX_HEAD = 0`, a fresh RX context has head 0)
    /// while software kept posting and polling at its old slots:
    /// already-sent TX descriptors go out again and the head
    /// write-back trips `InvalidTxHead`, and RX waits on a slot the
    /// device does not reach until it laps the ring.
    ///
    /// Sequence: disable both queues and confirm `QENA_STAT` dropped
    /// (only then has the device stopped DMA on this pair), reset the
    /// rings (`reset_after_quiesce`), rewrite both contexts with the
    /// new limit (`configure`), enable. `rx_max_frame` moves only if
    /// the contexts were written. Returns the number of submitted TX
    /// packets whose completion the restart discarded. On `Err` the
    /// pair may be left disabled; the caller fails the PF into the
    /// recovery pump, which rebuilds every queue.
    ///
    /// # Safety
    /// `csr` must be this PF's mapped BAR0, `hmc` its published HMC,
    /// and `queue_index` / `pf_id` / `rdylist` / `base_queue` the
    /// values bring-up configured this pair with.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn restart_with_rx_frame(
        &mut self,
        csr: &MmioRegion,
        hmc: &LanHmc,
        queue_index: u32,
        pf_id: u8,
        rdylist: u16,
        base_queue: u16,
        max_frame: u16,
    ) -> Result<u64, I40eError> {
        // SAFETY: caller-asserted mapped CSR window.
        let (rx_ena, tx_ena) = unsafe {
            self.disable(csr, base_queue);
            (
                csr.read32(reg_qrx_ena(self.pf_q)),
                csr.read32(reg_qtx_ena(self.pf_q)),
            )
        };
        if rx_ena & QENA_STAT != 0 {
            return Err(I40eError::RxQueueEnableTimeout);
        }
        if tx_ena & QENA_STAT != 0 {
            return Err(I40eError::TxQueueEnableTimeout);
        }
        // SAFETY: both queues of this pair report disabled, so the
        // device no longer DMAs to or from its rings or buffers; the
        // caller holds the pair's lock.
        let dropped = unsafe { self.reset_after_quiesce() };
        let old = core::mem::replace(&mut self.rx_max_frame, max_frame);
        // SAFETY: caller-asserted CSR window, HMC and configuration.
        if let Err(e) = unsafe { self.configure(csr, hmc, queue_index, pf_id, rdylist) } {
            self.rx_max_frame = old;
            return Err(e);
        }
        // SAFETY: caller-asserted mapped CSR window.
        unsafe { self.enable(csr, base_queue)? };
        Ok(dropped)
    }

    /// Enable both queues and wait for the device to acknowledge.
    ///
    /// # Safety
    /// `csr` must be this PF's mapped BAR0.
    pub unsafe fn enable(&self, csr: &MmioRegion, base_queue: u16) -> Result<(), I40eError> {
        // SAFETY: caller-asserted mapped CSR window.
        unsafe {
            pre_tx_queue_cfg(csr, base_queue, self.pf_q, true);
            // Let any enable/disable already in flight finish before
            // asking for a new state — a REQ written while STAT is
            // still catching up is lost.
            wait_queue_settled(csr, reg_qtx_ena(self.pf_q));
            csr.write32(reg_qtx_head(self.pf_q), 0);
            set_queue_enable(csr, reg_qtx_ena(self.pf_q), true)?;
            wait_queue_state(csr, reg_qtx_ena(self.pf_q), true)
                .map_err(|_| I40eError::TxQueueEnableTimeout)?;

            wait_queue_settled(csr, reg_qrx_ena(self.pf_q));
            set_queue_enable(csr, reg_qrx_ena(self.pf_q), true)?;
            wait_queue_state(csr, reg_qrx_ena(self.pf_q), true)
                .map_err(|_| I40eError::RxQueueEnableTimeout)?;

            // Hand the device the RX ring, less the one slot that
            // keeps a full ring distinguishable from an empty one.
            csr.write32(reg_qrx_tail(self.pf_q), RX_TAIL_INIT as u32);
        }
        dma_barrier();
        Ok(())
    }

    /// Disable both queues. Errors are swallowed — this runs on the
    /// teardown path where there is nothing useful to do with them.
    ///
    /// # Safety
    /// `csr` must be this PF's mapped BAR0.
    pub unsafe fn disable(&self, csr: &MmioRegion, base_queue: u16) {
        // SAFETY: caller-asserted mapped CSR window.
        unsafe {
            wait_queue_settled(csr, reg_qrx_ena(self.pf_q));
            let _ = set_queue_enable(csr, reg_qrx_ena(self.pf_q), false);
            let _ = wait_queue_state(csr, reg_qrx_ena(self.pf_q), false);
            pre_tx_queue_cfg(csr, base_queue, self.pf_q, false);
            wait_queue_settled(csr, reg_qtx_ena(self.pf_q));
            let _ = set_queue_enable(csr, reg_qtx_ena(self.pf_q), false);
            let _ = wait_queue_state(csr, reg_qtx_ena(self.pf_q), false);
        }
    }

    /// Reclaim only a validated prefix of the submitted descriptors. Packet
    /// buffers sit on EOP slots, so a partial head advance cannot release them.
    pub fn reclaim(&mut self) -> Result<(), I40eError> {
        let head = self.tx_head();
        dma_barrier();
        let outstanding = (self.tx_next + RING_LEN - self.tx_clean) % RING_LEN;
        if head >= RING_LEN as u32 {
            return Err(I40eError::InvalidTxHead);
        }
        let completed = (head as u16 + RING_LEN - self.tx_clean) % RING_LEN;
        if completed > outstanding {
            return Err(I40eError::InvalidTxHead);
        }
        while self.tx_clean != head as u16 {
            if let Some(buffer) = self.tx_bufs[self.tx_clean as usize].take() {
                self.recycle_tx(buffer);
            }
            self.tx_clean = (self.tx_clean + 1) % RING_LEN;
            self.tx_completed = self.tx_completed.wrapping_add(1);
        }
        Ok(())
    }

    /// Return a completion-owned buffer to the exact cache it came from. The
    /// vectors were reserved and filled at queue setup, so these pushes cannot
    /// allocate. External zero-copy frames intentionally retain their original
    /// lifecycle and simply drop after hardware completion.
    fn recycle_tx(&mut self, buffer: TxBuffer) {
        match buffer.cache {
            TxCache::Small => {
                debug_assert!(self.tx_small_free.len() < self.tx_small_free.capacity());
                self.tx_small_free.push(buffer.buf);
            }
            TxCache::Large => {
                debug_assert!(self.tx_large_free.len() < self.tx_large_free.capacity());
                self.tx_large_free.push(buffer.buf);
            }
            TxCache::External => drop(buffer.buf),
        }
    }

    /// Monotonic progress avoids mistaking a full lap for a stalled head.
    pub fn tx_progress(&self) -> u64 {
        self.tx_completed
    }

    pub fn tx_pending(&self) -> bool {
        self.tx_clean != self.tx_next
    }

    /// Publish a whole packet atomically, including a TSO context when needed.
    /// Success transfers a private DMA copy to the ring until EOP completes.
    /// No waiting occurs under the queue lock. `mtu` is the programmed
    /// MTU, threaded into `TxPlan::parse` (issue #802): the parse
    /// caps non-TSO frames at the MTU (VLAN-aware) and TSO segments
    /// at the MTU, so there is no second cap here. A frame shorter
    /// than [`MIN_TX_LEN`] is zero-padded to it in the copy, as Linux
    /// `i40e_lan_xmit_frame` does.
    ///
    /// # Safety
    /// `csr` must be this PF's mapped BAR0 with this queue enabled.
    pub unsafe fn submit(
        &mut self,
        csr: &MmioRegion,
        frame: &[u8],
        meta: TxMeta,
        mtu: u32,
    ) -> Result<(), I40eError> {
        let plan = super::offload::TxPlan::parse(frame, meta, mtu)?;
        self.reclaim()?;
        // Bytes handed to the device: the frame, zero-padded to the
        // hardware minimum.
        let tx_len = frame.len().max(MIN_TX_LEN);
        // 4-KiB chunks stay within i40e's 16-KiB buffer limit and DMA read
        // boundary restrictions. The entire header is in the first chunk.
        let count = tx_len.div_ceil(4096) + usize::from(plan.context.is_some());
        let free = (self.tx_clean + RING_LEN - self.tx_next - 1) % RING_LEN;
        if count > free as usize {
            return Err(I40eError::TxRingFull);
        }
        // The copy path has no allocator fallback. Empty cache is bounded
        // backpressure, just like a full descriptor ring. The packet is either
        // MTU-sized or a permitted TSO-sized frame (validated by `TxPlan`).
        let (mut buffer, cache) = if frame.len() <= TX_SMALL_BUF_BYTES {
            (
                self.tx_small_free.pop().ok_or(I40eError::NoMemory)?,
                TxCache::Small,
            )
        } else {
            (
                self.tx_large_free.pop().ok_or(I40eError::NoMemory)?,
                TxCache::Large,
            )
        };
        debug_assert!(buffer.len() >= tx_len);
        buffer.as_mut_slice()[..frame.len()].copy_from_slice(frame);
        // Cache buffers are reused: pad with zeros, not an earlier frame.
        buffer.as_mut_slice()[frame.len()..tx_len].fill(0);
        plan.prepare(&mut buffer.as_mut_slice()[..frame.len()]);
        let mut slot = self.tx_next;
        if let Some((word0, word1)) = plan.context {
            self.write_tx(slot, word0, word1);
            slot = (slot + 1) % RING_LEN;
        }
        let mut offset = 0;
        while offset < tx_len {
            let len = (tx_len - offset).min(4096);
            let last = offset + len == tx_len;
            let command = plan.command
                | TX_DESC_CMD_ICRC
                | if last {
                    TX_DESC_CMD_EOP | TX_DESC_CMD_RS
                } else {
                    0
                };
            let qw1 = (command << TXD_QW1_CMD_SHIFT)
                | (plan.offset << TXD_QW1_OFFSET_SHIFT)
                | ((len as u64) << TXD_QW1_TX_BUF_SZ_SHIFT);
            self.write_tx(slot, buffer.dma_addr().raw() + offset as u64, qw1);
            if last {
                self.tx_bufs[slot as usize] = Some(TxBuffer { buf: buffer, cache });
                break;
            }
            slot = (slot + 1) % RING_LEN;
            offset += len;
        }
        self.tx_next = (slot + 1) % RING_LEN;
        dma_barrier();
        // SAFETY: caller owns the enabled queue; all referenced buffers are
        // retained in tx_bufs before the device is allowed to fetch.
        unsafe { csr.write32(reg_qtx_tail(self.pf_q), self.tx_next as u32) };
        Ok(())
    }

    /// Zero-copy counterpart to [`Self::submit`] (P-F): publish a frame that
    /// already lives in an owned `DmaBuffer` at `buffer[offset..offset+len]` —
    /// no `alloc_coherent` + copy. The buffer is retained in `tx_bufs` until
    /// the device completes EOP, exactly like `submit` retains its private
    /// copy. On a ring-full (or pre-DMA error) the buffer is handed back in the
    /// `Err` so the caller can retry without losing it; on success ownership
    /// transfers to the ring. `mtu` is the programmed MTU (see `submit`).
    /// A frame shorter than [`MIN_TX_LEN`] goes through `submit`'s
    /// zero-padded copy instead (the caller's buffer need not have room
    /// for the pad); on success its buffer is released at once.
    ///
    /// # Safety
    /// `csr` must be this PF's mapped BAR0 with this queue enabled.
    pub unsafe fn submit_frame(
        &mut self,
        csr: &MmioRegion,
        mut buffer: DmaBuffer,
        offset: usize,
        len: usize,
        meta: TxMeta,
        mtu: u32,
    ) -> Result<(), (I40eError, DmaBuffer)> {
        if offset + len > buffer.len() {
            return Err((I40eError::FrameTooLong, buffer));
        }
        if len < MIN_TX_LEN {
            let mut short = [0u8; MIN_TX_LEN];
            short[..len].copy_from_slice(&buffer.as_slice()[offset..offset + len]);
            // SAFETY: forwarded from caller.
            return unsafe { self.submit(csr, &short[..len], meta, mtu) }.map_err(|e| (e, buffer));
        }
        let plan = match super::offload::TxPlan::parse(
            &buffer.as_slice()[offset..offset + len],
            meta,
            mtu,
        ) {
            Ok(p) => p,
            Err(e) => return Err((e, buffer)),
        };
        if let Err(e) = self.reclaim() {
            return Err((e, buffer));
        }
        let count = len.div_ceil(4096) + usize::from(plan.context.is_some());
        let free = (self.tx_clean + RING_LEN - self.tx_next - 1) % RING_LEN;
        if count > free as usize {
            return Err((I40eError::TxRingFull, buffer));
        }
        // Offload seeds (pseudo-header checksum) are written in place into the
        // frame's own buffer — the device reads them straight back.
        plan.prepare(&mut buffer.as_mut_slice()[offset..offset + len]);
        let base = buffer.dma_addr().raw() + offset as u64;
        let mut slot = self.tx_next;
        if let Some((word0, word1)) = plan.context {
            self.write_tx(slot, word0, word1);
            slot = (slot + 1) % RING_LEN;
        }
        let mut chunk = 0;
        while chunk < len {
            let clen = (len - chunk).min(4096);
            let last = chunk + clen == len;
            let command = plan.command
                | TX_DESC_CMD_ICRC
                | if last {
                    TX_DESC_CMD_EOP | TX_DESC_CMD_RS
                } else {
                    0
                };
            let qw1 = (command << TXD_QW1_CMD_SHIFT)
                | (plan.offset << TXD_QW1_OFFSET_SHIFT)
                | ((clen as u64) << TXD_QW1_TX_BUF_SZ_SHIFT);
            self.write_tx(slot, base + chunk as u64, qw1);
            if last {
                self.tx_bufs[slot as usize] = Some(TxBuffer {
                    buf: buffer,
                    cache: TxCache::External,
                });
                break;
            }
            slot = (slot + 1) % RING_LEN;
            chunk += clen;
        }
        self.tx_next = (slot + 1) % RING_LEN;
        dma_barrier();
        // SAFETY: caller owns the enabled queue; the buffer is retained in
        // tx_bufs before the device is allowed to fetch.
        unsafe { csr.write32(reg_qtx_tail(self.pf_q), self.tx_next as u32) };
        Ok(())
    }

    fn write_tx(&self, slot: u16, word0: u64, word1: u64) {
        let off = slot as u64 * DESC_BYTES;
        // SAFETY: slot is reduced modulo RING_LEN at every transition.
        unsafe {
            core::ptr::write_volatile(self.tx_ring.cpu_mut_ptr_at::<u64>(off), word0.to_le());
            core::ptr::write_volatile(self.tx_ring.cpu_mut_ptr_at::<u64>(off + 8), word1.to_le());
        }
    }

    /// Compatibility entry point; returns after submission, not wire completion.
    /// # Safety
    /// Same queue ownership requirements as `submit`.
    pub unsafe fn transmit(
        &mut self,
        csr: &MmioRegion,
        frame: &[u8],
        mtu: u32,
    ) -> Result<(), I40eError> {
        // SAFETY: forwarded from caller.
        unsafe { self.submit(csr, frame, TxMeta::plain(), mtu) }
    }

    /// Pop one received frame, if any.
    ///
    /// # Safety
    /// `csr` must be this PF's mapped BAR0.
    pub unsafe fn receive_with_meta(
        &mut self,
        csr: &MmioRegion,
    ) -> Option<Option<(alloc::vec::Vec<u8>, RxMeta)>> {
        let slot = self.rx_next;
        let off = slot as u64 * DESC_BYTES;
        // SAFETY: `off + 16 <= RING_BYTES`; in the writeback format
        // qword 1 holds status/error/length.
        let status = unsafe { core::ptr::read_volatile(self.rx_ring.cpu_ptr_at::<u64>(off + 8)) };
        if !rx_desc_done(status) {
            return None;
        }

        dma_barrier();
        let len = rx_desc_len(status) as usize;
        let errors = rx_desc_errors(status);
        // Reject every fragment of an unsupported multi-buffer packet, including
        // its final EOF descriptor. Checksum failures still go to software.
        let discard = self.rx_discard || !rx_desc_eof(status);
        self.rx_discard = !rx_desc_eof(status);
        let payload =
            if !discard && errors & 0x07 == 0 && len > 0 && len <= self.rx_max_frame as usize {
                let mut packet = alloc::vec![0u8; len];
                for (i, byte) in packet.iter_mut().enumerate() {
                    // SAFETY: DD plus DMA barrier makes the completed RX buffer CPU-owned.
                    *byte = unsafe {
                        core::ptr::read_volatile(
                            self.rx_bufs[slot as usize].cpu_ptr_at::<u8>(i as u64),
                        )
                    };
                }
                Some((packet, super::offload::rx_metadata(status)))
            } else {
                None
            };

        // Re-arm: back to the read format, pointing at the same
        // buffer.
        let phys = self.rx_bufs[slot as usize].dma_addr().raw();
        // SAFETY: as above.
        unsafe {
            core::ptr::write_volatile(self.rx_ring.cpu_mut_ptr_at::<u64>(off), phys);
            core::ptr::write_volatile(self.rx_ring.cpu_mut_ptr_at::<u64>(off + 8), 0);
        }
        dma_barrier();

        self.rx_next = (slot + 1) % RING_LEN;
        // The re-armed slot becomes the new held-back one: publishing
        // `tail = slot` gives the device everything from its current
        // head up to (but not including) this slot, which is the same
        // one-slot gap the ring started with.
        // SAFETY: caller-asserted mapped CSR window.
        unsafe { csr.write32(reg_qrx_tail(self.pf_q), slot as u32) };
        dma_barrier();

        Some(payload)
    }

    /// Zero-copy counterpart to [`Self::receive_with_meta`] (P-F): hand the
    /// device-filled RX buffer out as an owned `DmaBuffer` (plus its length and
    /// checksum metadata) and swap a fresh buffer into the slot, instead of
    /// copying the frame into a `Vec`. Return shape mirrors `receive_with_meta`:
    /// outer `None` = nothing pending, inner `None` = a fragment/error the
    /// device still re-arms but software discards, inner `Some` = a delivered
    /// frame. A refill-allocation failure leaves the frame in the ring (returns
    /// outer `None`) so it is retried rather than dropped with no replacement.
    ///
    /// # Safety
    /// `csr` must be this PF's mapped BAR0.
    pub unsafe fn receive_frame(
        &mut self,
        csr: &MmioRegion,
    ) -> Option<Option<(DmaBuffer, usize, RxMeta)>> {
        let slot = self.rx_next;
        let off = slot as u64 * DESC_BYTES;
        // SAFETY: `off + 16 <= RING_BYTES`; writeback qword 1 holds status.
        let status = unsafe { core::ptr::read_volatile(self.rx_ring.cpu_ptr_at::<u64>(off + 8)) };
        if !rx_desc_done(status) {
            return None;
        }
        dma_barrier();
        let len = rx_desc_len(status) as usize;
        let errors = rx_desc_errors(status);
        let eof = rx_desc_eof(status);
        let deliver = !self.rx_discard
            && eof
            && errors & 0x07 == 0
            && len > 0
            && len <= self.rx_max_frame as usize;

        // Hand out the filled buffer only when deliverable AND a replacement is
        // in hand, so the slot is never left empty. On a refill failure, bail
        // before mutating any state so the frame is retried next poll.
        let (payload, phys) = if deliver {
            let replacement = match self
                .dma_device
                .alloc_coherent(RX_BUF_BYTES, DomainId::DRIVER_0)
            {
                Ok(b) => b,
                Err(_) => return None,
            };
            let repl_phys = replacement.dma_addr().raw();
            let filled = core::mem::replace(&mut self.rx_bufs[slot as usize], replacement);
            let meta = super::offload::rx_metadata(status);
            (Some((filled, len, meta)), repl_phys)
        } else {
            // Fragment / error: re-arm the same buffer, deliver nothing.
            (None, self.rx_bufs[slot as usize].dma_addr().raw())
        };
        self.rx_discard = !eof;

        // Re-arm the slot in the read format, pointing at `phys`.
        // SAFETY: as above.
        unsafe {
            core::ptr::write_volatile(self.rx_ring.cpu_mut_ptr_at::<u64>(off), phys);
            core::ptr::write_volatile(self.rx_ring.cpu_mut_ptr_at::<u64>(off + 8), 0);
        }
        dma_barrier();
        self.rx_next = (slot + 1) % RING_LEN;
        // SAFETY: caller-asserted mapped CSR window.
        unsafe { csr.write32(reg_qrx_tail(self.pf_q), slot as u32) };
        dma_barrier();
        Some(payload)
    }

    /// Compatibility helper that discards RX checksum metadata.
    /// # Safety
    /// Same requirements as `receive_with_meta`.
    pub unsafe fn receive(&mut self, csr: &MmioRegion) -> Option<alloc::vec::Vec<u8>> {
        // SAFETY: forwarded from caller.
        unsafe { self.receive_with_meta(csr) }
            .flatten()
            .map(|(packet, _)| packet)
    }
}

/// `i40e_pre_tx_queue_cfg` — tell the TX unit a queue is about to be
/// enabled or disabled.
///
/// The register is indexed by *absolute* queue number, which is the
/// PF's base queue plus the relative index, and the block is that
/// number divided by 128.
///
/// # Safety
/// `csr` must be this PF's mapped BAR0.
pub unsafe fn pre_tx_queue_cfg(csr: &MmioRegion, base_queue: u16, pf_q: u16, enable: bool) {
    let abs = base_queue as u32 + pf_q as u32;
    let block = abs / 128;
    let index = abs % 128;
    // SAFETY: caller-asserted mapped CSR window.
    let mut val = unsafe { csr.read32(reg_gllan_txpre_qdis(block)) };
    val &= !TXPRE_QDIS_QINDX_MASK;
    val |= index & TXPRE_QDIS_QINDX_MASK;
    val |= if enable {
        TXPRE_QDIS_CLEAR_QDIS
    } else {
        TXPRE_QDIS_SET_QDIS
    };
    // SAFETY: same.
    unsafe { csr.write32(reg_gllan_txpre_qdis(block), val) };
}

/// Set or clear a queue's `QENA_REQ` bit, preserving the rest.
///
/// # Safety
/// `csr` must be this PF's mapped BAR0 and `reg` a queue-enable
/// register offset within it.
unsafe fn set_queue_enable(csr: &MmioRegion, reg: u64, enable: bool) -> Result<(), I40eError> {
    // SAFETY: caller-asserted.
    let mut val = unsafe { csr.read32(reg) };
    if enable {
        val |= QENA_REQ;
    } else {
        val &= !QENA_REQ;
    }
    // SAFETY: same.
    unsafe { csr.write32(reg, val) };
    dma_barrier();
    Ok(())
}

/// Wait for `QENA_STAT` to catch up with whatever `QENA_REQ` already
/// holds, so a fresh request is not written over an in-flight one.
///
/// The result is deliberately discarded: Linux's loop also falls
/// through on timeout and lets the subsequent state wait report the
/// real failure, which names the queue direction.
///
/// # Safety
/// As [`set_queue_enable`].
unsafe fn wait_queue_settled(csr: &MmioRegion, reg: u64) {
    let _ = narf_scheduler::responsive_spin_until(
        || {
            // SAFETY: caller-asserted.
            let v = unsafe { csr.read32(reg) };
            ((v & QENA_REQ) != 0) == ((v & QENA_STAT) != 0)
        },
        narf_time::Deadline::after_ms(QUEUE_ENA_TIMEOUT_MS),
    );
}

/// Wait for `QENA_STAT` to match the requested state.
///
/// # Safety
/// As [`set_queue_enable`].
unsafe fn wait_queue_state(csr: &MmioRegion, reg: u64, enabled: bool) -> Result<(), ()> {
    let ok = narf_scheduler::responsive_spin_until(
        || {
            // SAFETY: caller-asserted.
            let v = unsafe { csr.read32(reg) };
            (v & QENA_STAT != 0) == enabled
        },
        narf_time::Deadline::after_ms(QUEUE_ENA_TIMEOUT_MS),
    );
    if ok {
        Ok(())
    } else {
        Err(())
    }
}

pub(super) mod runtime_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn fake_csr() -> (DmaBuffer, MmioRegion) {
        let mut memory = alloc_coherent(0x130000, DomainId::DRIVER_0).unwrap();
        memory.as_mut_slice().fill(0);
        let csr = MmioRegion {
            phys: memory.phys_addr(),
            virt: memory.as_mut_ptr() as u64,
            len: memory.len() as u64,
            kind: narf_bus::BarKind::Mmio32 {
                prefetchable: false,
            },
        };
        (memory, csr)
    }
    fn complete(queue: &QueuePair, head: u32) {
        // SAFETY: simulated device writes only the dedicated head-writeback word.
        unsafe {
            core::ptr::write_volatile(
                queue
                    .tx_ring
                    .cpu_mut_ptr_at::<u32>(RING_LEN as u64 * DESC_BYTES),
                head,
            );
        }
    }
    fn descriptor(queue: &QueuePair, slot: u16) -> (u64, u64) {
        // SAFETY: test slot bounded by RING_LEN.
        unsafe {
            (
                core::ptr::read_volatile(queue.tx_ring.cpu_ptr_at::<u64>(slot as u64 * DESC_BYTES)),
                core::ptr::read_volatile(
                    queue
                        .tx_ring
                        .cpu_ptr_at::<u64>(slot as u64 * DESC_BYTES + 8),
                ),
            )
        }
    }

    /// `(tx_next, tx_clean, rx_next, rx_max_frame)` of a pair.
    pub(in crate::i40e) fn cursors(queue: &QueuePair) -> (u16, u16, u16, u16) {
        (
            queue.tx_next,
            queue.tx_clean,
            queue.rx_next,
            queue.rx_max_frame,
        )
    }

    /// RX descriptor `slot` as `(qword0, qword1, buffer DMA address)`.
    pub(in crate::i40e) fn rx_descriptor(queue: &QueuePair, slot: u16) -> (u64, u64, u64) {
        let off = slot as u64 * DESC_BYTES;
        // SAFETY: test slot bounded by RING_LEN.
        unsafe {
            (
                core::ptr::read_volatile(queue.rx_ring.cpu_ptr_at::<u64>(off)),
                core::ptr::read_volatile(queue.rx_ring.cpu_ptr_at::<u64>(off + 8)),
                queue.rx_bufs[slot as usize].dma_addr().raw(),
            )
        }
    }

    pub(in crate::i40e) fn inject_rx(queue: &QueuePair, bytes: &[u8]) {
        assert!(bytes.len() <= RX_BUF_BYTES);
        // SAFETY: test fixture owns this ring with no physical DMA agent. Slot
        // zero is initially armed and the helper completes it exactly once.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                queue.rx_bufs[0].cpu_mut_ptr_at::<u8>(0),
                bytes.len(),
            );
            core::ptr::write_volatile(
                queue.rx_ring.cpu_mut_ptr_at::<u64>(8),
                1 | 2 | (1 << 3) | (26 << 30) | ((bytes.len() as u64) << 38),
            );
        }
    }

    fn smoke_i40e_tso_wrap_and_dma_ownership() -> TestResult {
        let (_memory, csr) = fake_csr();
        let mut queue = QueuePair::alloc(narf_io::DmaDevice::coherent(), 0).unwrap();
        let small = super::super::tests::tcp_packet(false, 0);
        for index in 0..62 {
            // SAFETY: MMIO and DMA are backed by test-owned memory, no live device.
            unsafe {
                queue.submit(&csr, &small, TxMeta::plain(), 1500).unwrap();
            }
            complete(&queue, index + 1);
            queue.reclaim().unwrap();
        }
        let packet = super::super::tests::tcp_packet(false, 9000);
        // SAFETY: test-owned simulated queue.
        unsafe {
            queue
                .submit(&csr, &packet, TxMeta::with_tso(1460), 1500)
                .unwrap();
        }
        if queue.tx_next != 2
            || descriptor(&queue, 62).1 & 15 != 1
            || descriptor(&queue, 63).1 >> 34 & 0x3fff != 4096
            || descriptor(&queue, 0).1 >> 34 & 0x3fff != 4096
            || descriptor(&queue, 1).1 >> 34 & 0x3fff != 862
            || descriptor(&queue, 63).1 & (3 << 4) != 0
            || descriptor(&queue, 1).1 & (3 << 4) != 3 << 4
        {
            return TestResult::Fail("wrapped TSO context/data/EOP descriptor sequence wrong");
        }
        if queue.tx_bufs[1].is_none() {
            return TestResult::Fail("EOP does not own DMA buffer");
        }
        complete(&queue, 1);
        queue.reclaim().unwrap();
        if queue.tx_bufs[1].is_none() {
            return TestResult::Fail("partial completion freed packet DMA");
        }
        complete(&queue, 2);
        queue.reclaim().unwrap();
        if queue.tx_pending()
            || queue.tx_progress() != 66
            || queue.tx_bufs.iter().any(Option::is_some)
        {
            return TestResult::Fail("completed packet leaked ring credits/DMA ownership");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/i40e", smoke_i40e_tso_wrap_and_dma_ownership);

    fn smoke_i40e_tx_credit_and_bad_head() -> TestResult {
        let (_memory, csr) = fake_csr();
        let mut queue = QueuePair::alloc(narf_io::DmaDevice::coherent(), 0).unwrap();
        let packet = super::super::tests::tcp_packet(false, 10);
        for _ in 0..RING_LEN - 1 {
            // SAFETY: test-owned simulated MMIO and descriptors.
            unsafe {
                queue.submit(&csr, &packet, TxMeta::plain(), 1500).unwrap();
            }
        }
        let saved = descriptor(&queue, 63);
        // SAFETY: test-owned simulated queue.
        if unsafe { queue.submit(&csr, &packet, TxMeta::plain(), 1500) }
            != Err(I40eError::TxRingFull)
            || queue.tx_next != 63
            || descriptor(&queue, 63) != saved
        {
            return TestResult::Fail("full ring modified descriptors/tail");
        }
        complete(&queue, 64);
        if queue.reclaim() != Err(I40eError::InvalidTxHead)
            || queue.tx_bufs.iter().filter(|slot| slot.is_some()).count() != 63
        {
            return TestResult::Fail("out-of-bounds head released DMA buffers");
        }
        complete(&queue, 63);
        queue.reclaim().unwrap();
        complete(&queue, 0);
        if queue.reclaim() != Err(I40eError::InvalidTxHead) {
            return TestResult::Fail("head beyond submitted interval accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/i40e", smoke_i40e_tx_credit_and_bad_head);

    fn smoke_i40e_copy_tx_reuses_queue_local_dma() -> TestResult {
        let (_memory, csr) = fake_csr();
        let mut queue = QueuePair::alloc(narf_io::DmaDevice::coherent(), 0).unwrap();
        let packet = super::super::tests::tcp_packet(false, 10);
        let free_before = queue.tx_small_free.len();

        // SAFETY: test-owned simulated queue.
        unsafe { queue.submit(&csr, &packet, TxMeta::plain(), 1500).unwrap() };
        let first_phys = descriptor(&queue, 0).0;
        if queue.tx_small_free.len() + 1 != free_before {
            return TestResult::Fail("copy submit did not consume a prepared TX buffer");
        }
        complete(&queue, 1);
        queue.reclaim().unwrap();
        if queue.tx_small_free.len() != free_before {
            return TestResult::Fail("TX completion did not return the prepared buffer");
        }

        // SAFETY: test-owned simulated queue. The LIFO cache must give the
        // just-completed DMA storage back rather than allocate a replacement.
        unsafe { queue.submit(&csr, &packet, TxMeta::plain(), 1500).unwrap() };
        if descriptor(&queue, 1).0 != first_phys {
            return TestResult::Fail("copy submit did not reuse queue-local DMA storage");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/i40e",
        smoke_i40e_copy_tx_reuses_queue_local_dma
    );

    fn smoke_i40e_submit_frame_zero_copy() -> TestResult {
        let (_memory, csr) = fake_csr();
        let mut queue = QueuePair::alloc(narf_io::DmaDevice::coherent(), 0).unwrap();
        let packet = super::super::tests::tcp_packet(false, 100);
        let len = packet.len();
        // The frame's own DMA buffer — what the stack would have built into.
        let mut buf = alloc_coherent(len, DomainId::DRIVER_0).unwrap();
        buf.as_mut_slice()[..len].copy_from_slice(&packet);
        let buf_phys = buf.dma_addr().raw();
        // SAFETY: test-owned simulated queue.
        if unsafe { queue.submit_frame(&csr, buf, 0, len, TxMeta::plain(), 1500) }.is_err() {
            return TestResult::Fail("submit_frame rejected a frame on an empty ring");
        }
        // Zero copy: the descriptor DMAs the frame's OWN buffer, not a fresh one.
        if descriptor(&queue, 0).0 != buf_phys {
            return TestResult::Fail("submit_frame did not DMA the frame's own buffer");
        }
        // The EOP slot retains the buffer (ownership transferred to the ring).
        if queue.tx_bufs[0].is_none() {
            return TestResult::Fail("submit_frame did not retain the frame buffer at EOP");
        }

        // Give-back-on-full: fill the ring, then a further submit_frame hands the
        // buffer back in the Err rather than consuming or dropping it.
        let small = super::super::tests::tcp_packet(false, 10);
        while queue.tx_next != RING_LEN - 1 {
            // SAFETY: test-owned simulated queue.
            unsafe { queue.submit(&csr, &small, TxMeta::plain(), 1500).unwrap() };
        }
        let mut again = alloc_coherent(len, DomainId::DRIVER_0).unwrap();
        again.as_mut_slice()[..len].copy_from_slice(&packet);
        let again_phys = again.dma_addr().raw();
        // SAFETY: test-owned simulated queue, ring now full.
        match unsafe { queue.submit_frame(&csr, again, 0, len, TxMeta::plain(), 1500) } {
            Err((I40eError::TxRingFull, returned)) => {
                if returned.dma_addr().raw() != again_phys {
                    return TestResult::Fail("ring-full did not hand back the same buffer");
                }
            }
            _ => {
                return TestResult::Fail("submit_frame on a full ring should give the buffer back")
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/i40e", smoke_i40e_submit_frame_zero_copy);

    /// Frames shorter than `I40E_MIN_TX_LEN` (17) are zero-padded to
    /// it, on the copy path and on the zero-copy path (Linux
    /// `i40e_lan_xmit_frame` -> `skb_put_padto`).
    fn smoke_i40e_tx_pads_short_frames() -> TestResult {
        let (_memory, csr) = fake_csr();
        let mut queue = QueuePair::alloc(narf_io::DmaDevice::coherent(), 0).unwrap();
        let bsz =
            |queue: &QueuePair, slot: u16| (descriptor(queue, slot).1 >> 34 & 0x3fff) as usize;
        // Dirty the LIFO cache's head buffer with a full-size frame.
        // SAFETY: test-owned simulated queue.
        unsafe {
            queue
                .submit(&csr, &[0xFF; 64], TxMeta::plain(), 1500)
                .unwrap()
        };
        complete(&queue, 1);
        queue.reclaim().unwrap();
        // Copy path: 14 bytes go out as 17, the pad zeroed.
        // SAFETY: test-owned simulated queue.
        unsafe {
            queue
                .submit(&csr, &[0x11; 14], TxMeta::plain(), 1500)
                .unwrap()
        };
        if bsz(&queue, 1) != MIN_TX_LEN {
            return TestResult::Fail("short copy-path frame not padded to 17 bytes");
        }
        match &queue.tx_bufs[1] {
            Some(b)
                if b.buf.as_slice()[..14] == [0x11; 14] && b.buf.as_slice()[14..17] == [0; 3] => {}
            _ => return TestResult::Fail("short copy-path frame pad not zeroed"),
        }
        // Zero-copy path: a 15-byte frame in a 15-byte buffer.
        let mut own = alloc_coherent(15, DomainId::DRIVER_0).unwrap();
        own.as_mut_slice()[..15].fill(0x22);
        let own_phys = own.dma_addr().raw();
        // SAFETY: test-owned simulated queue.
        if unsafe { queue.submit_frame(&csr, own, 0, 15, TxMeta::plain(), 1500) }.is_err() {
            return TestResult::Fail("short zero-copy frame rejected");
        }
        if bsz(&queue, 2) != MIN_TX_LEN || descriptor(&queue, 2).0 == own_phys {
            return TestResult::Fail("short zero-copy frame not sent from a padded copy");
        }
        match &queue.tx_bufs[2] {
            Some(b)
                if b.buf.as_slice()[..15] == [0x22; 15] && b.buf.as_slice()[15..17] == [0; 2] => {}
            _ => return TestResult::Fail("short zero-copy frame pad not zeroed"),
        }
        // A 17-byte frame and anything longer go out unpadded.
        // SAFETY: test-owned simulated queue.
        unsafe {
            queue
                .submit(&csr, &[0x33; 18], TxMeta::plain(), 1500)
                .unwrap()
        };
        if bsz(&queue, 3) != 18 {
            return TestResult::Fail("frame above the minimum was resized");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/i40e", smoke_i40e_tx_pads_short_frames);

    fn smoke_i40e_rx_fragment_discard_and_metadata() -> TestResult {
        let (_memory, csr) = fake_csr();
        let mut queue = QueuePair::alloc(narf_io::DmaDevice::coherent(), 0).unwrap();
        for slot in 0..3u16 {
            let status = 1 | if slot == 0 { 0 } else { 2 } | (1 << 3) | (26 << 30) | (64u64 << 38);
            // SAFETY: simulated device completes these RX slots in order.
            unsafe {
                core::ptr::write_volatile(
                    queue
                        .rx_ring
                        .cpu_mut_ptr_at::<u64>(slot as u64 * DESC_BYTES + 8),
                    status,
                );
            }
        }
        // SAFETY: all descriptor/buffer pointers belong to the simulated queue.
        unsafe {
            if queue.receive_with_meta(&csr) != Some(None)
                || queue.receive_with_meta(&csr) != Some(None)
            {
                return TestResult::Fail("multi-buffer packet leaked a fragment");
            }
            match queue.receive_with_meta(&csr) {
                Some(Some((bytes, meta))) if bytes.len() == 64 && meta.csum_l3 && meta.csum_l4 => {}
                _ => return TestResult::Fail("valid RX lost payload/checksum metadata"),
            }
            if queue.receive_with_meta(&csr).is_some() || csr.read32(reg_qrx_tail(0)) != 2 {
                return TestResult::Fail("RX drain/rearm did not preserve held-back slot");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/i40e",
        smoke_i40e_rx_fragment_discard_and_metadata
    );
}
