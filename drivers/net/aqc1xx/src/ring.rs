//! TX/RX descriptor rings — Linux `atlantic/aq_ring.c` / `aq_ring.h`.
//!
//! The ring bookkeeping is Linux's: `sw_tail` is the next slot the
//! driver fills, `hw_head` the next slot the hardware has not yet
//! completed (advanced by `hw_ring_tx_head_update` /
//! `hw_ring_rx_receive`), `sw_head` the next completed slot the driver
//! has not yet cleaned; one slot always stays empty
//! ([`AqRing::avail_dx`]).
//!
//! ## NARF buffer model (deliberate asymmetry)
//!
//! Linux maps the skb for TX (`aq_nic_map_skb`) and pages for RX
//! (`aq_get_rxpages`, page flip/reuse). This ring keeps one persistent
//! DMA copy buffer per slot instead (`bufs`): TX copies the frame into
//! `bufs[sw_tail]`, RX hands the hardware `bufs[slot]` and copies the
//! completed frame out in [`AqRing::rx_clean`]. The descriptor and
//! head/tail conversation is unchanged. Multi-descriptor RX chains
//! (jumbo / LRO, `buff->next`) are counted and dropped here; lane data
//! ports `aq_add_rx_fragment` and the page-flip model.

#![allow(dead_code)]

use alloc::vec::Vec;
use core::sync::atomic::{compiler_fence, Ordering};

use narf_driver_runtime::{alloc_coherent, DmaBuffer, DomainId};

use crate::hw::{
    netif_f, AqNicCfg, AqResult, NicError, AQ_CFG_RESTART_DESC_THRES, AQ_CFG_RX_FRAME_MAX,
    AQ_CFG_RX_REFILL_THRES, AQ_CFG_SKB_FRAGS_MAX, AQ_CFG_TX_CLEAN_BUDGET, AQ_CFG_TX_FRAME_MAX,
};

/// `enum atl_ring_type`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AtlRingType {
    Tx,
    Rx,
}

/// `struct aq_ring_param_s`.
#[derive(Copy, Clone, Debug, Default)]
pub struct AqRingParam {
    pub vec_idx: u32,
    pub cpu: u32,
    /// `cpumask_t affinity_mask` (bit per CPU, first 64 CPUs).
    pub affinity_mask: u64,
}

/// `struct aq_ring_buff_s`. Linux packs the RX / EOP / TxC views into
/// a union; here they are plain fields.
#[derive(Copy, Clone, Debug, Default)]
pub struct AqRingBuff {
    /// `pa` (RX/TX buffer DMA address).
    pub pa: u64,
    // RX view.
    pub rss_hash: u32,
    pub next: u16,
    pub is_hash_l4: bool,
    pub vlan_rx_tag: u16,
    // TxC view.
    pub mss: u32,
    pub len_l2: u8,
    pub len_l3: u8,
    pub len_l4: u8,
    pub is_ipv6: bool,
    pub len_pkt: u32,
    pub vlan_tx_tag: u16,
    // Flags word.
    pub len: u16,
    pub is_ip_cso: bool,
    pub is_udp_cso: bool,
    pub is_tcp_cso: bool,
    pub is_cso_err: bool,
    pub is_sop: bool,
    pub is_eop: bool,
    pub is_gso_tcp: bool,
    pub is_gso_udp: bool,
    pub is_mapped: bool,
    pub is_cleaned: bool,
    pub is_error: bool,
    pub is_vlan: bool,
    pub is_lro: bool,
    pub request_ts: bool,
    pub clk_sel: u8,
    pub eop_index: u16,
    /// EOP view: an skb/xdpf is attached (NARF: a frame was posted).
    pub has_frame: bool,
}

impl AqRingBuff {
    /// `buff->flags = 0U`: clears the flags word (and with it `len`
    /// and `eop_index`), leaving the address/union views.
    pub fn clear_flags(&mut self) {
        self.len = 0;
        self.is_ip_cso = false;
        self.is_udp_cso = false;
        self.is_tcp_cso = false;
        self.is_cso_err = false;
        self.is_sop = false;
        self.is_eop = false;
        self.is_gso_tcp = false;
        self.is_gso_udp = false;
        self.is_mapped = false;
        self.is_cleaned = false;
        self.is_error = false;
        self.is_vlan = false;
        self.is_lro = false;
        self.request_ts = false;
        self.clk_sel = 0;
        self.eop_index = 0;
    }
}

/// `struct aq_ring_stats_rx_s`.
#[derive(Copy, Clone, Debug, Default)]
pub struct AqRingStatsRx {
    pub errors: u64,
    pub packets: u64,
    pub bytes: u64,
    pub lro_packets: u64,
    pub jumbo_packets: u64,
    pub alloc_fails: u64,
    pub skb_alloc_fails: u64,
    pub polls: u64,
    pub pg_losts: u64,
    pub pg_flips: u64,
    pub pg_reuses: u64,
    pub xdp_aborted: u64,
    pub xdp_drop: u64,
    pub xdp_pass: u64,
    pub xdp_tx: u64,
    pub xdp_invalid: u64,
    pub xdp_redirect: u64,
}

/// `struct aq_ring_stats_tx_s`.
#[derive(Copy, Clone, Debug, Default)]
pub struct AqRingStatsTx {
    pub errors: u64,
    pub packets: u64,
    pub bytes: u64,
    pub queue_restarts: u64,
}

/// `union aq_ring_stats_s` (both views kept).
#[derive(Copy, Clone, Debug, Default)]
pub struct AqRingStats {
    pub rx: AqRingStatsRx,
    pub tx: AqRingStatsTx,
}

/// What the PTP step of `aq_ring_tx_clean` hands back (lane ptp).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum TxTsEvent {
    /// `aq_ptp_tx_hwtstamp(aq_nic, ts)`.
    Stamp(u64),
    /// `aq_ptp_tx_skb_drop_head(aq_nic)` (the timestamp never came).
    DropHead,
}

/// The PTP step of `aq_ring_tx_clean` (lane ptp): the backend for
/// `hw_ring_tx_ptp_get_ts`, `jiffies` for `ptp_ts_deadline`, and where
/// the outcome goes.
pub(crate) struct TxTsHook<'a> {
    pub ops: &'a dyn crate::hw::HwOps,
    /// Monotonic ns; `ptp_ts_deadline` is in the same unit.
    pub now_ns: u64,
    pub event: &'a mut dyn FnMut(TxTsEvent),
}

/// One frame [`AqRing::rx_clean`] took off the ring, ready for the
/// stack (`napi_gro_receive` in Linux).
#[derive(Debug)]
pub struct AqRxFrame {
    pub data: Vec<u8>,
    pub meta: narf_net::RxMeta,
}

/// `struct aq_ring_s`.
pub struct AqRing {
    pub buff_ring: Vec<AqRingBuff>,
    /// `dx_ring` / `dx_ring_pa`: the descriptor array.
    pub dx_ring: Option<DmaBuffer>,
    /// Hardware queue index (`AQ_NIC_CFG_TCVEC2RING`).
    pub idx: u32,
    pub hw_head: u32,
    pub sw_head: u32,
    pub sw_tail: u32,
    /// Descriptors.
    pub size: u32,
    /// Descriptor size in bytes.
    pub dx_size: u32,
    pub page_order: u16,
    pub page_offset: u16,
    pub frame_max: u16,
    pub tail_size: u16,
    pub stats: AqRingStats,
    pub dx_ring_pa: u64,
    pub ring_type: AtlRingType,
    pub ptp_ts_deadline: u64,
    /// NARF per-slot copy buffers (see the module header).
    pub(crate) bufs: Vec<DmaBuffer>,
    /// `__netif_subqueue_stopped` for this ring's queue.
    pub(crate) queue_stopped: bool,
    /// This is the PTP TX/RX ring (`aq_ptp_ring`), set by lane ptp's
    /// `aq_ptp_ring_alloc`.
    pub is_ptp: bool,
}

impl core::fmt::Debug for AqRing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqRing")
            .field("idx", &self.idx)
            .field("ring_type", &self.ring_type)
            .field("size", &self.size)
            .field("hw_head", &self.hw_head)
            .field("sw_head", &self.sw_head)
            .field("sw_tail", &self.sw_tail)
            .finish_non_exhaustive()
    }
}

// SAFETY: the ring owns its DMA buffers (identity-mapped pages); the
// raw pointers inside `DmaBuffer` are the only reason auto `Send` is not
// derived. Rings are only touched under the NIC lock.
unsafe impl Send for AqRing {}

impl AqRing {
    fn empty(idx: u32, size: u32, dx_size: u32, ring_type: AtlRingType) -> Self {
        Self {
            buff_ring: Vec::new(),
            dx_ring: None,
            idx,
            hw_head: 0,
            sw_head: 0,
            sw_tail: 0,
            size,
            dx_size,
            page_order: 0,
            page_offset: 0,
            frame_max: 0,
            tail_size: 0,
            stats: AqRingStats::default(),
            dx_ring_pa: 0,
            ring_type,
            ptp_ts_deadline: 0,
            bufs: Vec::new(),
            queue_stopped: false,
            is_ptp: false,
        }
    }

    /// `aq_ring_alloc`: the zeroed `buff_ring` and the coherent
    /// descriptor array (`size * dx_size` bytes), plus the NARF
    /// per-slot copy buffers of `buf_len` bytes. On failure everything
    /// allocated so far is released (`aq_ring_free`).
    fn alloc(&mut self, buf_len: usize) -> AqResult {
        let mut buff_ring = Vec::new();
        buff_ring
            .try_reserve_exact(self.size as usize)
            .map_err(|_| NicError::NoMemory)?;
        buff_ring.resize(self.size as usize, AqRingBuff::default());
        self.buff_ring = buff_ring;
        let bytes = (self.size * self.dx_size) as usize;
        let dx = match alloc_coherent(bytes, DomainId::DRIVER_0) {
            Ok(b) => b,
            Err(_) => {
                self.free();
                return Err(NicError::NoMemory);
            }
        };
        self.dx_ring_pa = dx.dma_addr().raw();
        self.dx_ring = Some(dx);
        let mut bufs = Vec::new();
        if bufs.try_reserve_exact(self.size as usize).is_err() {
            self.free();
            return Err(NicError::NoMemory);
        }
        for _ in 0..self.size {
            match alloc_coherent(buf_len, DomainId::DRIVER_0) {
                Ok(b) => bufs.push(b),
                Err(_) => {
                    self.free();
                    return Err(NicError::NoMemory);
                }
            }
        }
        self.bufs = bufs;
        Ok(())
    }

    /// `aq_ring_tx_alloc`.
    pub fn tx_alloc(idx: u32, cfg: &AqNicCfg) -> AqResult<Self> {
        let mut ring = Self::empty(
            idx,
            cfg.txds,
            u32::from(cfg.aq_hw_caps.txd_size),
            AtlRingType::Tx,
        );
        ring.alloc(AQ_CFG_TX_FRAME_MAX as usize)?;
        Ok(ring)
    }

    /// `aq_ring_rx_alloc`: `frame_max = AQ_CFG_RX_FRAME_MAX`, page
    /// order from the frame size (or `cfg.rxpageorder` when larger);
    /// no XDP program (NARF has none), so `page_offset` / `tail_size`
    /// stay 0.
    pub fn rx_alloc(idx: u32, cfg: &AqNicCfg) -> AqResult<Self> {
        let mut ring = Self::empty(
            idx,
            cfg.rxds,
            u32::from(cfg.aq_hw_caps.rxd_size),
            AtlRingType::Rx,
        );
        ring.frame_max = AQ_CFG_RX_FRAME_MAX as u16;
        const PAGE_SIZE: u32 = 4096;
        let pages =
            AQ_CFG_RX_FRAME_MAX / PAGE_SIZE + u32::from(AQ_CFG_RX_FRAME_MAX % PAGE_SIZE != 0);
        // fls(pages) - 1
        let mut order = (32 - pages.leading_zeros()).saturating_sub(1);
        if cfg.rxpageorder > order {
            order = cfg.rxpageorder;
        }
        ring.page_order = order as u16;
        ring.alloc(ring.frame_max as usize)?;
        Ok(ring)
    }

    /// `aq_ring_init`.
    pub fn init(&mut self, ring_type: AtlRingType) {
        self.hw_head = 0;
        self.sw_head = 0;
        self.sw_tail = 0;
        self.ring_type = ring_type;
    }

    /// `aq_ring_next_dx`.
    pub fn next_dx(&self, dx: u32) -> u32 {
        let dx = dx + 1;
        if dx >= self.size {
            0
        } else {
            dx
        }
    }

    /// `aq_ring_avail_dx`: free slots, keeping one empty.
    pub fn avail_dx(&self) -> u32 {
        if self.sw_tail >= self.sw_head {
            (self.size - 1) - self.sw_tail + self.sw_head
        } else {
            self.sw_head - self.sw_tail - 1
        }
    }

    /// `aq_ring_dx_in_range(h, i, t)`.
    pub fn dx_in_range(h: u32, i: u32, t: u32) -> bool {
        if h <= t {
            i >= h && i < t
        } else {
            i >= h || i < t
        }
    }

    /// `aq_ring_update_queue_state`.
    pub fn update_queue_state(&mut self) {
        if self.avail_dx() <= AQ_CFG_SKB_FRAGS_MAX {
            self.queue_stop();
        } else if self.avail_dx() > AQ_CFG_RESTART_DESC_THRES {
            self.queue_wake();
        }
    }

    /// `aq_ring_queue_wake`.
    pub fn queue_wake(&mut self) {
        if self.queue_stopped {
            self.queue_stopped = false;
            self.stats.tx.queue_restarts += 1;
        }
    }

    /// `aq_ring_queue_stop`.
    pub fn queue_stop(&mut self) {
        self.queue_stopped = true;
    }

    /// The DMA address of descriptor `idx`.
    pub fn desc_pa(&self, idx: u32) -> u64 {
        self.dx_ring_pa + u64::from(idx) * u64::from(self.dx_size)
    }

    /// Write the four little-endian dwords of descriptor `idx`.
    pub fn write_desc(&self, idx: u32, words: [u32; 4]) {
        let Some(dx) = self.dx_ring.as_ref() else {
            return;
        };
        let base = u64::from(idx) * u64::from(self.dx_size);
        for (i, w) in words.iter().enumerate() {
            // SAFETY: `dx` is this ring's coherent descriptor array of
            // `size * dx_size` bytes; `idx < size` (callers wrap with
            // `next_dx`) and `i < 4`, so the aligned dword is in bounds.
            unsafe {
                core::ptr::write_volatile(dx.cpu_mut_ptr_at::<u32>(base + i as u64 * 4), w.to_le());
            }
        }
    }

    /// Read dword `dword` of descriptor `idx` (one volatile load).
    pub fn read_desc_dword(&self, idx: u32, dword: usize) -> u32 {
        let Some(dx) = self.dx_ring.as_ref() else {
            return 0;
        };
        let off = u64::from(idx) * u64::from(self.dx_size) + dword as u64 * 4;
        // SAFETY: as in `write_desc`; `dword < 4`.
        u32::from_le(unsafe { core::ptr::read_volatile(dx.cpu_ptr_at::<u32>(off)) })
    }

    /// Write dword `dword` of descriptor `idx` (one volatile store).
    pub fn write_desc_dword(&self, idx: u32, dword: usize, value: u32) {
        let Some(dx) = self.dx_ring.as_ref() else {
            return;
        };
        let off = u64::from(idx) * u64::from(self.dx_size) + dword as u64 * 4;
        // SAFETY: as in `write_desc`; `dword < 4`.
        unsafe { core::ptr::write_volatile(dx.cpu_mut_ptr_at::<u32>(off), value.to_le()) }
    }

    /// DMA address of slot `idx`'s copy buffer.
    pub fn buf_pa(&self, idx: u32) -> u64 {
        self.bufs
            .get(idx as usize)
            .map(|b| b.dma_addr().raw())
            .unwrap_or(0)
    }

    /// Copy `frame` into slot `idx`'s TX copy buffer.
    pub(crate) fn copy_to_slot(&self, idx: u32, frame: &[u8]) -> bool {
        let Some(buf) = self.bufs.get(idx as usize) else {
            return false;
        };
        if frame.len() > buf.len() {
            return false;
        }
        for (i, b) in frame.iter().enumerate() {
            // SAFETY: `buf` is slot `idx`'s identity-mapped copy buffer;
            // `i < frame.len() <= buf.len()`.
            unsafe { core::ptr::write_volatile(buf.cpu_mut_ptr_at::<u8>(i as u64), *b) };
        }
        compiler_fence(Ordering::SeqCst);
        true
    }

    /// Read `len` bytes out of slot `idx`'s copy buffer.
    pub(crate) fn copy_from_slot(&self, idx: u32, len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let Some(buf) = self.bufs.get(idx as usize) else {
            return out;
        };
        let len = len.min(buf.len());
        out.reserve_exact(len);
        for i in 0..len {
            // SAFETY: slot `idx`'s identity-mapped copy buffer the NIC
            // just filled; `i < len <= buf.len()`.
            out.push(unsafe { core::ptr::read_volatile(buf.cpu_ptr_at::<u8>(i as u64)) });
        }
        out
    }

    /// `aq_ring_tx_clean`: walk `sw_head` up to `hw_head` (budget
    /// `AQ_CFG_TX_CLEAN_BUDGET`), stopping at a multi-descriptor packet
    /// whose EOP the hardware has not passed yet. Returns `!!budget`.
    /// (NARF: buffers are persistent, so "unmap" is a no-op. Only the
    /// PTP TX ring requests timestamps; it is cleaned through
    /// [`AqRing::tx_clean_ts`].)
    pub fn tx_clean(&mut self) -> bool {
        self.tx_clean_ts(None)
    }

    /// [`AqRing::tx_clean`] with Linux's PTP TX timestamp step (lane
    /// ptp): at the EOP of a frame that requested a timestamp
    /// (`request_ts`) and when the backend has `hw_ring_tx_ptp_get_ts`,
    /// a written-back timestamp goes to `aq_ptp_tx_hwtstamp`; none yet
    /// stops the walk until `ptp_ts_deadline`, after which the skb-ring
    /// head is dropped (`aq_ptp_tx_skb_drop_head`) and the frame
    /// completes without counting.
    pub(crate) fn tx_clean_ts(&mut self, mut ts: Option<TxTsHook<'_>>) -> bool {
        let mut budget = AQ_CFG_TX_CLEAN_BUDGET;
        while budget != 0 && self.sw_head != self.hw_head {
            let head = self.sw_head;
            let buff = self.buff_ring[head as usize];
            if buff.is_mapped
                && buff.is_sop
                && !buff.is_eop
                && buff.eop_index != 0xFFFF
                && !Self::dx_in_range(self.sw_head, u32::from(buff.eop_index), self.hw_head)
            {
                break;
            }
            let mut counted = buff.is_eop && buff.has_frame;
            if buff.is_eop && buff.request_ts {
                if let Some(h) = ts.as_mut() {
                    if h.ops.supports(crate::hw::HwOp::RingTxPtpGetTs) {
                        let t = h.ops.hw_ring_tx_ptp_get_ts(self);
                        if t == 0 {
                            if h.now_ns <= self.ptp_ts_deadline {
                                let b = &mut self.buff_ring[head as usize];
                                b.is_mapped = false;
                                b.pa = 0;
                                break;
                            }
                            // Timeout: drain skb_ring head to keep in
                            // sync with buff_ring.
                            (h.event)(TxTsEvent::DropHead);
                            self.buff_ring[head as usize].request_ts = false;
                            counted = false;
                        } else {
                            (h.event)(TxTsEvent::Stamp(t));
                        }
                    }
                }
            }
            if counted {
                self.stats.tx.packets += 1;
                self.stats.tx.bytes += u64::from(buff.len_pkt);
            }
            let b = &mut self.buff_ring[head as usize];
            b.has_frame = false;
            b.pa = 0;
            b.eop_index = 0xFFFF;
            self.sw_head = self.next_dx(self.sw_head);
            budget -= 1;
        }
        budget != 0
    }

    /// `aq_ring_tx_deinit`: drop everything still queued.
    pub fn tx_deinit(&mut self) {
        while self.sw_head != self.sw_tail {
            let b = &mut self.buff_ring[self.sw_head as usize];
            b.has_frame = false;
            self.sw_head = self.next_dx(self.sw_head);
        }
    }

    /// `aq_rx_checksum`: the stack's checksum verdict for `buff`.
    pub fn rx_checksum(&mut self, features: u64, buff: &AqRingBuff) -> narf_net::RxMeta {
        let mut meta = narf_net::RxMeta::default();
        if features & netif_f::RXCSUM == 0 {
            return meta;
        }
        if buff.is_cso_err {
            self.stats.rx.errors += 1;
            return meta;
        }
        if buff.is_ip_cso {
            meta.csum_l3 = true;
        }
        if buff.is_udp_cso || buff.is_tcp_cso {
            meta.csum_l4 = true;
        }
        meta
    }

    /// `__aq_ring_rx_clean` for single-buffer frames: deliver
    /// `sw_head..hw_head` into `out` (budget-bounded, incrementing
    /// `work_done`), counting errors. Multi-descriptor chains are
    /// counted and dropped (see the module header).
    pub fn rx_clean(
        &mut self,
        features: u64,
        work_done: &mut i32,
        budget: i32,
        out: &mut Vec<AqRxFrame>,
    ) -> AqResult {
        self.rx_clean_ts(features, work_done, budget, out, None)
    }

    /// [`AqRing::rx_clean`] with Linux's PTP-ring step (lane ptp): on the
    /// PTP RX ring `extract_ts` (`aq_ptp_extract_ts`) returns the
    /// timestamp-trailer length to strip from the frame and, when that
    /// is nonzero, its hardware timestamp (`skb_hwtstamps`).
    pub(crate) fn rx_clean_ts(
        &mut self,
        features: u64,
        work_done: &mut i32,
        mut budget: i32,
        out: &mut Vec<AqRxFrame>,
        mut extract_ts: Option<&mut dyn FnMut(&[u8]) -> (u16, u64)>,
    ) -> AqResult {
        while self.sw_head != self.hw_head && budget > 0 {
            let head = self.sw_head;
            let buff = self.buff_ring[head as usize];
            if !buff.is_cleaned && !buff.is_eop {
                // Chain (jumbo / LRO): wait until the hardware completed
                // it up to EOP (Linux leaves `sw_head` in place and
                // retries), then mark every buffer cleaned and drop the
                // frame (lane data assembles fragments).
                let mut next = u32::from(buff.next);
                let mut chain = alloc::vec::Vec::new();
                let mut frags = 0u32;
                loop {
                    if next >= self.size {
                        return Err(NicError::Io);
                    }
                    frags += 1;
                    if !Self::dx_in_range(head, next, self.hw_head) || frags > AQ_CFG_SKB_FRAGS_MAX
                    {
                        return Ok(());
                    }
                    chain.push(next);
                    let b = self.buff_ring[next as usize];
                    if b.is_eop {
                        break;
                    }
                    next = u32::from(b.next);
                }
                for c in chain {
                    self.buff_ring[c as usize].is_cleaned = true;
                }
                self.stats.rx.errors += 1;
                self.sw_head = self.next_dx(self.sw_head);
                budget -= 1;
                *work_done += 1;
                continue;
            }
            self.sw_head = self.next_dx(self.sw_head);
            budget -= 1;
            *work_done += 1;
            if buff.is_cleaned {
                continue;
            }
            if buff.is_error {
                self.stats.rx.errors += 1;
                continue;
            }
            let mut data = self.copy_from_slot(head, usize::from(buff.len));
            let mut hwtstamp = None;
            if self.is_ptp {
                if let Some(extract) = extract_ts.as_mut() {
                    let (trailer, ts) = extract(&data);
                    if trailer > 0 {
                        hwtstamp = Some(ts);
                    }
                    data.truncate(data.len().saturating_sub(usize::from(trailer)));
                }
            }
            let mut meta = self.rx_checksum(features, &buff);
            meta.timestamp_ns = hwtstamp;
            // __vlan_hwaccel_put_tag for a stripped tag.
            if buff.is_vlan {
                meta.vlan_tag = Some(buff.vlan_rx_tag);
            }
            self.stats.rx.packets += 1;
            self.stats.rx.bytes += data.len() as u64;
            out.push(AqRxFrame { data, meta });
        }
        Ok(())
    }

    /// `aq_ring_rx_fill`: once at least `min(AQ_CFG_RX_REFILL_THRES,
    /// size / 2)` slots are free, hand every free slot back with a
    /// `frame_max`-byte buffer, advancing `sw_tail`.
    pub fn rx_fill(&mut self) -> AqResult {
        if self.avail_dx() < core::cmp::min(AQ_CFG_RX_REFILL_THRES, self.size / 2) {
            return Ok(());
        }
        let mut i = self.avail_dx();
        while i != 0 {
            i -= 1;
            let tail = self.sw_tail;
            let pa = self.buf_pa(tail);
            let frame_max = self.frame_max;
            let b = &mut self.buff_ring[tail as usize];
            b.clear_flags();
            b.len = frame_max;
            b.pa = pa;
            self.sw_tail = self.next_dx(self.sw_tail);
        }
        Ok(())
    }

    /// `aq_ring_rx_deinit`: release every buffer the ring still owns
    /// (NARF: persistent buffers stay allocated until `free`).
    pub fn rx_deinit(&mut self) {
        self.sw_head = self.sw_tail;
    }

    /// `aq_ring_free`.
    pub fn free(&mut self) {
        self.buff_ring = Vec::new();
        self.bufs = Vec::new();
        self.dx_ring = None;
        self.dx_ring_pa = 0;
    }

    /// `aq_ring_fill_stats_data`: the per-queue ethtool counters, in
    /// `aq_ethtool_queue_{rx,tx}_stat_names` order.
    pub fn fill_stats_data(&self, data: &mut Vec<u64>) -> u32 {
        if self.ring_type == AtlRingType::Rx {
            let s = &self.stats.rx;
            let v = [
                s.packets,
                s.jumbo_packets,
                s.lro_packets,
                s.errors,
                s.alloc_fails,
                s.skb_alloc_fails,
                s.polls,
                s.pg_flips,
                s.pg_reuses,
                s.pg_losts,
                s.xdp_aborted,
                s.xdp_drop,
                s.xdp_pass,
                s.xdp_tx,
                s.xdp_invalid,
                s.xdp_redirect,
            ];
            data.extend_from_slice(&v);
            v.len() as u32
        } else {
            let s = &self.stats.tx;
            data.extend_from_slice(&[s.packets, s.queue_restarts]);
            2
        }
    }
}

/// `aq_ring_hwts_rx_alloc(self, aq_nic, idx, size, dx_size)` (lane
/// ptp): the zeroed HWTS ring — no `buff_ring`, no buffers, one
/// coherent block of `size * dx_size + AQ_CFG_RXDS_DEF` bytes whose tail
/// past the descriptors is the scratch area every HWTS descriptor
/// points at (`hw_atl_b0_hw_ring_hwts_rx_fill`).
pub fn aq_ring_hwts_rx_alloc(idx: u32, size: u32, dx_size: u32) -> AqResult<AqRing> {
    let mut ring = AqRing::empty(idx, size, dx_size, AtlRingType::Rx);
    let sz = (size * dx_size + crate::hw::AQ_CFG_RXDS_DEF) as usize;
    match alloc_coherent(sz, DomainId::DRIVER_0) {
        Ok(dx) => {
            ring.dx_ring_pa = dx.dma_addr().raw();
            ring.dx_ring = Some(dx);
            Ok(ring)
        }
        Err(_) => {
            ring.free();
            Err(NicError::NoMemory)
        }
    }
}

/// `aq_ring_hwts_rx_free` — lane ptp.
pub fn aq_ring_hwts_rx_free(ring: &mut AqRing) {
    ring.free();
}

/// `aq_ring_hwts_rx_clean(self, aq_nic)` (lane ptp): every completed
/// HWTS writeback `sw_head..hw_head` is a TX timestamp — decode it
/// (`extract_hwts`) and hand it to `aq_ptp_tx_hwtstamp`.
pub fn aq_ring_hwts_rx_clean(ring: &mut AqRing, aq_nic: &mut crate::nic::AqNicInner) {
    while ring.sw_head != ring.hw_head {
        let mut p = [0u8; 16];
        let dwords = core::cmp::min(4, ring.dx_size as usize / 4);
        for d in 0..dwords {
            let w = ring.read_desc_dword(ring.sw_head, d);
            p[d * 4..d * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        let ops = aq_nic.aq_hw_ops;
        let ns = ops
            .extract_hwts(&mut aq_nic.hw, &p[..dwords * 4])
            .unwrap_or(0);
        crate::ptp::aq_ptp_tx_hwtstamp(aq_nic, ns);

        ring.sw_head = ring.next_dx(ring.sw_head);
    }
}

/// `aq_xdp_xmit` — lane data (NARF has no XDP program surface).
pub fn aq_xdp_xmit() -> AqResult<u32> {
    Err(NicError::NotSupported)
}
