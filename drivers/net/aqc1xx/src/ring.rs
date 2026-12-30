// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! TX/RX descriptor rings — Linux `atlantic/aq_ring.c` / `aq_ring.h`.
//!
//! The ring bookkeeping is Linux's: `sw_tail` is the next slot the
//! driver fills, `hw_head` the next slot the hardware has not yet
//! completed (advanced by `hw_ring_tx_head_update` /
//! `hw_ring_rx_receive`), `sw_head` the next completed slot the driver
//! has not yet cleaned; one slot always stays empty
//! ([`AqRing::avail_dx`]).
//!
//! ## RX: pages, flip and reuse
//!
//! Every RX slot owns a page of `PAGE_SIZE << page_order` bytes
//! ([`AqRxPage`], `struct aq_rxpage`) and hands the hardware
//! `frame_max` bytes of it at `pg_off`. A received frame (the skb or
//! `xdp_buff` Linux builds) holds a reference on each page it spans
//! ([`AqRxFrame`]); refilling a slot whose page is still referenced
//! flips to the page's next `frame_max` window, or drops the page once
//! it is used up, and a slot whose page only the ring holds reuses it
//! from `page_offset` (`aq_get_rxpages`). Multi-descriptor frames
//! (jumbo `buff->next = next slot`, LRO `buff->next = next_desc_ptr`)
//! are assembled from every buffer up to EOP (`__aq_ring_rx_clean`,
//! `aq_add_rx_fragment`). A page's reference count is its `Arc` count.
//!
//! ## TX: one DMA buffer per packet
//!
//! Linux maps the skb's head and frags (`aq_nic_map_skb`). An owned
//! `narf_net::Frame` (the owned-frame send hook, `try_xmit`) is mapped
//! in place: its one linear DMA buffer is the skb. A frame NARF's copy
//! send hook only lends is copied into one coherent buffer per packet.
//! Either way the packet is split into descriptors of at most
//! `AQ_CFG_TX_FRAME_MAX` bytes exactly where Linux splits frags and held
//! on the EOP slot (where Linux keeps `buff->skb` / `buff->xdpf`, see
//! [`AqTxBuf`]) until `aq_ring_tx_clean` passes it; dropping an owned
//! frame there returns its connection's byte charge (`tcp_wfree` at
//! `dev_kfree_skb_any`).
//!
//! The queue state `aq_ring_update_queue_state` stops and wakes is the
//! ring's `netdev_queue` (`AQ_NIC_RING2QMAP`), a
//! `narf_net::txq::TxQueue` the netdev binds when the TX queues start
//! (`netdev::netif_tx_start_all_queues`).

#![allow(dead_code)]

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_driver_macros::barrier::dma_wmb;
use narf_driver_runtime::{DmaBuffer, DomainId};
use narf_net::bypass::classifier::{
    XdpBuff, XdpFrame, XdpFrameBuf, XdpFrameInfo, XdpFrameSeg, XdpMemType, XdpRedirectTarget,
};
use narf_net::bypass::xdp_buff::XDP_MAX_FRAGS;

// The kernel services, through the OS facade (`crate::os`).
use crate::os::narf_lib::cpumask::CpuMask;
use crate::os::narf_lib::sync::with_shared_alloc;
use crate::os::narf_lib::tcb_arena::TcbArc;
use crate::os::{narf_driver_runtime, narf_io, narf_net};

use crate::hw::{
    netif_f, AqNicCfg, AqResult, NicError, AQ_CFG_RESTART_DESC_THRES, AQ_CFG_RX_FRAME_MAX,
    AQ_CFG_RX_HDR_SIZE, AQ_CFG_RX_REFILL_THRES, AQ_CFG_SKB_FRAGS_MAX, AQ_CFG_TX_CLEAN_BUDGET,
    AQ_CFG_XDP_PAGEORDER, AQ_XDP_HEADROOM, AQ_XDP_TAILROOM,
};

/// `PAGE_SIZE`.
pub const PAGE_SIZE: u32 = 4096;

/// A fixture NIC's ring device: coherent, no pool, all-ones masks (exactly
/// the plain `alloc_coherent` the rings used before they had a device).
static FIXTURE_DMA: narf_io::DmaDevice = narf_io::DmaDevice::coherent();

/// `aq_nic_get_dev(aq_nic)` for the ring allocations: the PCI function's
/// DMA facts ([`AqNicCfg::dma`]), or the fixture device.
pub(crate) fn ring_dev(cfg: &AqNicCfg) -> &narf_io::DmaDevice {
    cfg.dma.as_ref().unwrap_or(&FIXTURE_DMA)
}
/// `MAX_SKB_FRAGS` (`CONFIG_MAX_SKB_FRAGS`, 17).
pub const MAX_SKB_FRAGS: u32 = 17;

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
    /// `cpumask_t affinity_mask`.
    pub affinity_mask: CpuMask,
}

// ── Pages ───────────────────────────────────────────────────────────

/// A `struct page` of `PAGE_SIZE << order` bytes together with its DMA
/// mapping (`dev_alloc_pages` + `dma_map_page`): one coherent buffer.
pub struct AqPage {
    buf: DmaBuffer,
}

impl core::fmt::Debug for AqPage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AqPage")
            .field("daddr", &self.daddr())
            .field("len", &self.buf.len())
            .finish()
    }
}

impl AqPage {
    /// `dev_alloc_pages(order)` + `dma_map_page` for the fixture device.
    pub fn alloc(order: u32) -> Option<Arc<Self>> {
        Self::alloc_for(&FIXTURE_DMA, order)
    }

    /// `dev_alloc_pages(order)` + `dma_map_page(aq_nic_get_dev(aq_nic),
    /// ..)`: one coherent buffer from `dev` (`dma_alloc_coherent`: under its
    /// coherent DMA mask, from its Devicetree pool when it is not coherent;
    /// NARF keeps RX data pages coherent instead of mapping a streaming
    /// page).
    pub fn alloc_for(dev: &narf_io::DmaDevice, order: u32) -> Option<Arc<Self>> {
        let buf =
            narf_io::dma_alloc_coherent(dev, (PAGE_SIZE as usize) << order, DomainId::DRIVER_0)
                .ok()?;
        Some(Arc::new(Self { buf }))
    }

    /// The page's DMA address.
    pub fn daddr(&self) -> u64 {
        self.buf.dma_addr().raw()
    }

    /// `PAGE_SIZE << order`.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Copy `out.len()` bytes at `off` out of the page (clamped).
    pub fn read(&self, off: u32, out: &mut [u8]) {
        let off = off as usize;
        let n = out.len().min(self.len().saturating_sub(off));
        for (i, b) in out[..n].iter_mut().enumerate() {
            // SAFETY: `off + i < len`, inside this page's coherent buffer.
            *b = unsafe { core::ptr::read_volatile(self.buf.cpu_ptr_at::<u8>((off + i) as u64)) };
        }
    }

    /// Write `data` at `off` (fixtures and the TX copy).
    pub fn write(&self, off: u32, data: &[u8]) {
        let off = off as usize;
        let n = data.len().min(self.len().saturating_sub(off));
        for (i, b) in data[..n].iter().enumerate() {
            // SAFETY: `off + i < len`, inside this page's coherent buffer.
            unsafe {
                core::ptr::write_volatile(self.buf.cpu_mut_ptr_at::<u8>((off + i) as u64), *b)
            };
        }
        dma_wmb();
    }

    /// The kernel address of byte `off` of the page.
    pub fn cpu_addr(&self, off: u32) -> usize {
        self.buf.cpu_mut_ptr_at::<u8>(u64::from(off)) as usize
    }

    /// The bytes `[off, off + len)` (clamped) as a mutable slice.
    ///
    /// # Safety
    /// The caller holds a frame reference on this page covering the
    /// range: the ring never reposts a window a frame still references
    /// (`aq_get_rxpages` flips past it or drops the page), so the
    /// hardware does not write it and no other slice aliases it.
    // DMA page memory, not a Rust-owned field: exclusivity comes from the
    // ring's page-reference protocol documented above.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn bytes_mut(&self, off: u32, len: u32) -> &mut [u8] {
        let off = (off as usize).min(self.len());
        let len = (len as usize).min(self.len() - off);
        // SAFETY: in bounds (clamped above); exclusivity per the contract.
        unsafe { core::slice::from_raw_parts_mut(self.buf.cpu_mut_ptr_at::<u8>(off as u64), len) }
    }
}

/// `aq_ptp_extract_ts`'s shape as the RX clean sees it: trailer bytes
/// stripped and the hardware timestamp, from the frame's tail.
pub type ExtractTsFn<'a> = dyn FnMut(&mut crate::hw::AqHw, &[u8]) -> (u16, u64) + 'a;

/// `struct aq_rxpage`: the slot's page, its DMA address, order and the
/// window offset.
#[derive(Clone, Debug, Default)]
pub struct AqRxPage {
    pub page: Option<Arc<AqPage>>,
    pub daddr: u64,
    pub order: u32,
    pub pg_off: u32,
}

impl AqRxPage {
    /// `aq_buf_daddr`.
    pub fn aq_buf_daddr(&self) -> u64 {
        self.daddr + u64::from(self.pg_off)
    }

    /// `page_ref_count(rxdata.page)`.
    pub fn page_ref_count(&self) -> usize {
        self.page.as_ref().map_or(0, Arc::strong_count)
    }
}

/// `aq_free_rxpage`: drop the ring's reference.
fn aq_free_rxpage(rxpage: &mut AqRxPage) {
    rxpage.page = None;
}

// ── Buffers ─────────────────────────────────────────────────────────

/// `struct aq_ring_buff_s`. Linux packs the RX / EOP / TxC views into
/// a union; here they are plain fields (the RX page is
/// [`AqRing::rxdata`], the EOP `skb` / `xdpf` [`AqRing::tx_bufs`]).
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

/// What an EOP slot holds while the hardware sends it.
#[derive(Debug)]
pub enum AqTxData {
    /// An skb's bytes, copied (`buff->skb`).
    Skb(DmaBuffer),
    /// An `ndo_xdp_xmit` frame another device lent, copied (`buff->xdpf`).
    Xdpf(DmaBuffer),
    /// An `ndo_xdp_xmit` frame handed over (`buff->xdpf`), mapped in place
    /// at its DMA addresses; dropping it at the clean returns its memory
    /// to the device it came from (`xdp_return_frame_rx_napi`).
    XdpFrame(XdpFrameBuf),
    /// An `XDP_TX` frame on the RX pages it arrived in (`buff->xdpf` over
    /// the RX page, `aq_get_rxpages_xdp`'s page references): the hardware
    /// reads the pages, and the clean drops the references
    /// (`xdp_return_frame_rx_napi`).
    XdpPage(AqRxFrame),
    /// An owned frame, mapped in place (`buff->skb`): the hardware reads
    /// its buffer from the payload offset.
    Frame(narf_net::Frame),
}

/// The packet an EOP slot completes (`buff->skb` / `buff->xdpf`) and its
/// length (`skb->len` / `xdp_get_frame_len`).
#[derive(Debug)]
pub struct AqTxBuf {
    pub data: AqTxData,
    pub len: u32,
}

impl AqTxBuf {
    /// The packet's buffer (none for an `XDP_TX` frame on its RX pages).
    fn buf(&self) -> Option<&DmaBuffer> {
        match &self.data {
            AqTxData::Skb(b) | AqTxData::Xdpf(b) => Some(b),
            AqTxData::Frame(f) => Some(f.buf()),
            AqTxData::XdpPage(_) | AqTxData::XdpFrame(_) => None,
        }
    }

    /// Where the packet starts in [`Self::buf`].
    fn data_offset(&self) -> usize {
        match &self.data {
            AqTxData::Skb(_) | AqTxData::Xdpf(_) | AqTxData::XdpPage(_) | AqTxData::XdpFrame(_) => {
                0
            }
            AqTxData::Frame(f) => f.offset() as usize,
        }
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

// ── PTP TX timestamp step (lane ptp) ────────────────────────────────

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

// ── Received frames ─────────────────────────────────────────────────

/// One buffer of a received frame: `frame_max`-window `len` bytes at
/// `off` in `page` (the reference is the skb frag's `page_ref_inc`).
#[derive(Clone, Debug)]
pub struct AqRxFrag {
    pub page: Arc<AqPage>,
    pub off: u32,
    pub len: u32,
}

/// One frame [`AqRing::rx_clean`] took off the ring: the skb (or, on
/// the XDP path, the `xdp_buff`) Linux builds, before
/// `napi_gro_receive` / the XDP program.
#[derive(Debug)]
pub struct AqRxFrame {
    /// The first buffer (the skb head / `xdp->data`).
    pub head: AqRxFrag,
    /// The rest of the chain (`skb_add_rx_frag` / `sinfo->frags`).
    pub frags: Vec<AqRxFrag>,
    /// Checksum verdict, stripped VLAN tag, RSS hash.
    pub meta: narf_net::RxMeta,
    /// `skb_record_rx_queue`: `AQ_NIC_RING2QMAP(ring)`, 0 on the PTP ring.
    pub queue: u16,
    /// The ring's hardware index (`aq_ring_tx[rx_ring->idx]` for XDP_TX).
    pub ring_idx: u32,
    /// Built by the XDP receive path (`__aq_ring_xdp_clean`): the program
    /// (if the ring has one) already decided, and the ring consumer's copy
    /// was taken before it ran.
    pub xdp: bool,
}

impl AqRxFrame {
    /// `skb->len` / `xdp_get_buff_len`.
    pub fn len(&self) -> usize {
        self.head.len as usize + self.frags.iter().map(|f| f.len as usize).sum::<usize>()
    }

    /// Whether the frame spans one buffer.
    pub fn is_linear(&self) -> bool {
        self.frags.is_empty()
    }

    /// The frame's bytes, linearised.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = alloc::vec![0u8; self.len()];
        let mut at = 0usize;
        for f in core::iter::once(&self.head).chain(self.frags.iter()) {
            f.page.read(f.off, &mut out[at..at + f.len as usize]);
            at += f.len as usize;
        }
        out
    }

    /// `xdp_convert_buff_to_frame` + `aq_get_rxpages_xdp`: the frame handed
    /// over as an `xdp_frame` (`MEM_TYPE_PAGE_SHARED`) that keeps this
    /// frame's page references until it is returned. `info` is the
    /// `xdp_buff` the program left (`-ENOSPC` when its headroom cannot hold
    /// the `xdp_frame`).
    pub fn into_xdp_frame(self, info: XdpFrameInfo) -> Result<XdpFrameBuf, i32> {
        let seg = |f: &AqRxFrag| XdpFrameSeg {
            cpu: f.page.cpu_addr(f.off),
            dma: f.page.daddr() + u64::from(f.off),
            len: f.len,
        };
        let data = seg(&self.head);
        // Another device or CPU returns the frame, in whichever domain.
        let (frags, mem) = with_shared_alloc(|| {
            let frags: Vec<XdpFrameSeg> = self.frags.iter().map(seg).collect();
            (frags, alloc::boxed::Box::new(self))
        });
        // SAFETY: each segment (and the head's headroom, inside the same
        // `frame_sz` window) lies in a page this frame holds a reference
        // on, which moves into the `xdp_frame`; the ring never reposts a
        // referenced window (`aq_get_rxpages` flips past it), so nothing
        // else touches the bytes until the frame is returned.
        unsafe { XdpFrameBuf::from_parts(data, frags, info, XdpMemType::PageShared, mem) }
    }

    /// The frame as `ndo_xdp_xmit` reads an `xdp_frame`: the head and the
    /// frags, in place. The pages stay referenced by `self`.
    pub fn as_xdp_frame(&self) -> XdpFrame<'_> {
        // SAFETY: each buffer holds a reference on its page and the ring
        // never reposts a window a frame still references (see
        // `AqPage::bytes_mut`); these are shared reads.
        let data: &[u8] = unsafe { self.head.page.bytes_mut(self.head.off, self.head.len) };
        let mut x = XdpFrame::linear(data);
        let nr = self.frags.len().min(XDP_MAX_FRAGS);
        for (dst, f) in x.frags.iter_mut().zip(self.frags.iter()).take(nr) {
            // SAFETY: as above.
            *dst = unsafe { f.page.bytes_mut(f.off, f.len) };
        }
        x.nr_frags = nr;
        x
    }
}

// ── XDP receive context (`__aq_ring_xdp_clean` / `aq_xdp_run_prog`) ─

/// A pristine copy of a frame for the ring consumer (NARF's RX mirror),
/// taken before the XDP program ran.
#[derive(Debug)]
pub struct AqRxMirror {
    pub bytes: Vec<u8>,
    pub meta: narf_net::RxMeta,
    pub queue: u16,
}

/// A frame `xdp_do_redirect` queued (`bq_enqueue`) for its target, which
/// `xdp_do_flush` hands it to once the NIC lock is released. The frame
/// owns its page references (`aq_get_rxpages_xdp`) until the target
/// returns it.
#[derive(Debug)]
pub struct AqXdpRedirect {
    pub target: XdpRedirectTarget,
    pub frame: XdpFrameBuf,
}

/// What the XDP receive path hands past the NIC lock: queued redirects and
/// the ring consumer's copies.
#[derive(Debug, Default)]
pub struct AqXdpOut {
    pub redirects: Vec<AqXdpRedirect>,
    pub mirrors: Vec<AqRxMirror>,
}

/// What `aq_xdp_run_prog` reaches besides the RX ring: the netdev (its
/// name), the XDP_TX ring (`aq_nic->aq_ring_tx[rx_ring->idx]`, `None` when
/// the hardware index has no TX ring), the ops for `hw_ring_tx_xmit` (the
/// hardware comes with the clean), which frames the ring consumer copies,
/// and where redirects queue.
pub(crate) struct AqXdpCtx<'a> {
    pub iface: &'a str,
    pub tx: Option<&'a mut AqRing>,
    pub ops: &'a dyn crate::hw::HwOps,
    /// Copy every frame for the aggregate ring consumer.
    pub mirror_all: bool,
    /// Copy frames of these queues (bit per queue) for their own ring
    /// consumer.
    pub mirror_queues: u64,
    pub out: &'a mut AqXdpOut,
}

impl AqXdpCtx<'_> {
    fn mirror(&mut self, f: &AqRxFrame) {
        let q = f.queue;
        if self.mirror_all || (q < 64 && self.mirror_queues & (1u64 << q) != 0) {
            self.out.mirrors.push(AqRxMirror {
                bytes: f.to_vec(),
                meta: f.meta,
                queue: q,
            });
        }
    }
}

// ── The ring ────────────────────────────────────────────────────────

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
    /// `xdp_prog`: the program the ring was allocated with
    /// (`aq_ring_rx_alloc`: `self->xdp_prog = aq_nic->xdp_prog`). It stays
    /// the ring's program until the ring is reallocated, even after
    /// `aq_xdp_setup` replaced the device's.
    pub xdp_prog: Option<crate::nic::AqXdpProg>,
    /// The XDP page layout (`page_offset` / `tail_size`) is in use.
    pub xdp_layout: bool,
    pub ring_type: AtlRingType,
    pub ptp_ts_deadline: u64,
    /// `buff_ring[i].rxdata` (RX rings).
    pub rxdata: Vec<AqRxPage>,
    /// `buff_ring[i].skb` / `.xdpf` of EOP slots (TX rings).
    pub(crate) tx_bufs: Vec<Option<AqTxBuf>>,
    /// The ring's `netdev_queue` (`netdev_get_tx_queue(ndev,
    /// AQ_NIC_RING2QMAP(ring->idx))`), bound by the netdev when the TX
    /// queues start; its stopped flag is `__netif_subqueue_stopped`.
    pub(crate) txq: Option<TcbArc<narf_net::txq::TxQueue>>,
    /// `__netif_subqueue_stopped` of a ring no netdev queue is bound to
    /// (fixture-built rings).
    xoff: bool,
    /// The zero-copy pool of the ring's `netdev_queue`, bound with
    /// [`Self::txq`]: a frame the stack built in a pool buffer returns it
    /// here when the clean frees the frame.
    pub(crate) tx_pool: Option<TcbArc<narf_io::pool::DmaPool>>,
    /// `aq_nic_get_dev(aq_nic)` for this ring's page allocations, kept by
    /// [`Self::alloc`] (`None`: the fixture device).
    pub(crate) dma: Option<narf_io::DmaDevice>,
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

// SAFETY: the ring owns its DMA buffers and pages; the CPU views inside
// `DmaBuffer` are the only reason auto `Send` might not be derived. Rings
// are only touched under the NIC lock.
unsafe impl Send for AqRing {}

/// `aq_ring_dx_in_range(h, i, t)`.
pub const fn aq_ring_dx_in_range(h: u32, i: u32, t: u32) -> bool {
    if h < t {
        h < i && i < t
    } else {
        h < i || i < t
    }
}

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
            xdp_prog: None,
            xdp_layout: false,
            ring_type,
            ptp_ts_deadline: 0,
            rxdata: Vec::new(),
            tx_bufs: Vec::new(),
            txq: None,
            xoff: false,
            tx_pool: None,
            dma: None,
            is_ptp: false,
        }
    }

    /// `aq_ring_alloc`: the zeroed `buff_ring` and the coherent
    /// descriptor array (`size * dx_size` bytes,
    /// `dma_alloc_coherent(aq_nic_get_dev(aq_nic), ..)`: under the device's
    /// coherent DMA mask, from its Devicetree pool when it is not
    /// coherent). On failure everything allocated so far is released
    /// (`aq_ring_free`).
    fn alloc(&mut self, dev: &narf_io::DmaDevice) -> AqResult {
        self.dma = Some(dev.clone());
        let n = self.size as usize;
        let mut buff_ring = Vec::new();
        if buff_ring.try_reserve_exact(n).is_err() {
            self.free();
            return Err(NicError::NoMemory);
        }
        buff_ring.resize(n, AqRingBuff::default());
        self.buff_ring = buff_ring;
        let side = if self.ring_type == AtlRingType::Rx {
            let mut v = Vec::new();
            let ok = v.try_reserve_exact(n).is_ok();
            v.resize(if ok { n } else { 0 }, AqRxPage::default());
            self.rxdata = v;
            ok
        } else {
            let mut v = Vec::new();
            let ok = v.try_reserve_exact(n).is_ok();
            v.resize_with(if ok { n } else { 0 }, || None);
            self.tx_bufs = v;
            ok
        };
        if !side {
            self.free();
            return Err(NicError::NoMemory);
        }
        let bytes = (self.size * self.dx_size) as usize;
        match narf_io::dma_alloc_coherent(dev, bytes, DomainId::DRIVER_0) {
            Ok(dx) => {
                self.dx_ring_pa = dx.dma_addr().raw();
                self.dx_ring = Some(dx);
                Ok(())
            }
            Err(_) => {
                self.free();
                Err(NicError::NoMemory)
            }
        }
    }

    /// `aq_ring_tx_alloc`.
    pub fn tx_alloc(idx: u32, cfg: &AqNicCfg) -> AqResult<Self> {
        let mut ring = Self::empty(
            idx,
            cfg.txds,
            u32::from(cfg.aq_hw_caps.txd_size),
            AtlRingType::Tx,
        );
        ring.alloc(ring_dev(cfg))?;
        Ok(ring)
    }

    /// `aq_ring_rx_alloc`: `frame_max = AQ_CFG_RX_FRAME_MAX`; with an XDP
    /// program order-2 pages with `AQ_XDP_HEADROOM` / `AQ_XDP_TAILROOM`
    /// around each window, else the smallest order holding a frame (or
    /// `cfg.rxpageorder` when larger) and no head/tail room.
    pub fn rx_alloc(idx: u32, cfg: &AqNicCfg, xdp_prog: bool) -> AqResult<Self> {
        Self::rx_alloc_layout(idx, cfg, xdp_prog, None)
    }

    /// [`AqRing::rx_alloc`] with the device's program (`aq_nic->xdp_prog`),
    /// which the ring keeps (`READ_ONCE(rx_ring->xdp_prog)` per frame).
    pub fn rx_alloc_xdp(
        idx: u32,
        cfg: &AqNicCfg,
        xdp_prog: Option<crate::nic::AqXdpProg>,
    ) -> AqResult<Self> {
        let layout = xdp_prog.is_some();
        Self::rx_alloc_layout(idx, cfg, layout, xdp_prog)
    }

    fn rx_alloc_layout(
        idx: u32,
        cfg: &AqNicCfg,
        xdp_layout: bool,
        prog: Option<crate::nic::AqXdpProg>,
    ) -> AqResult<Self> {
        let mut ring = Self::empty(
            idx,
            cfg.rxds,
            u32::from(cfg.aq_hw_caps.rxd_size),
            AtlRingType::Rx,
        );
        ring.xdp_prog = prog;
        ring.xdp_layout = xdp_layout;
        ring.frame_max = AQ_CFG_RX_FRAME_MAX as u16;
        // Only order-2 is allowed if XDP is enabled.
        if xdp_layout {
            ring.page_offset = AQ_XDP_HEADROOM as u16;
            ring.page_order = AQ_CFG_XDP_PAGEORDER as u16;
            ring.tail_size = AQ_XDP_TAILROOM as u16;
        } else {
            let frame_max = u32::from(ring.frame_max);
            let pages = frame_max / PAGE_SIZE + u32::from(frame_max % PAGE_SIZE != 0);
            // fls(pages) - 1
            let mut order = (32 - pages.leading_zeros()).saturating_sub(1);
            if cfg.rxpageorder > order {
                order = cfg.rxpageorder;
            }
            ring.page_offset = 0;
            ring.page_order = order as u16;
            ring.tail_size = 0;
        }
        ring.alloc(ring_dev(cfg))?;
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
        aq_ring_dx_in_range(h, i, t)
    }

    /// `aq_ring_update_queue_state`: stop the queue once no more than
    /// `AQ_CFG_SKB_FRAGS_MAX` descriptors are free, wake it once more
    /// than `AQ_CFG_RESTART_DESC_THRES` are.
    pub fn update_queue_state(&mut self) {
        if self.avail_dx() <= AQ_CFG_SKB_FRAGS_MAX {
            self.queue_stop();
        } else if self.avail_dx() > AQ_CFG_RESTART_DESC_THRES {
            self.queue_wake();
        }
    }

    /// `__netif_subqueue_stopped(ndev, AQ_NIC_RING2QMAP(ring->idx))`.
    pub(crate) fn queue_stopped(&self) -> bool {
        match &self.txq {
            Some(q) => q.is_stopped(),
            None => self.xoff,
        }
    }

    /// `aq_ring_queue_wake`: a stopped queue is woken
    /// (`netif_wake_subqueue`, which schedules the stack's wake pass) and
    /// counted in `queue_restarts`.
    pub fn queue_wake(&mut self) {
        let was_stopped = match &self.txq {
            Some(q) => q.wake(),
            None => core::mem::replace(&mut self.xoff, false),
        };
        if was_stopped {
            self.stats.tx.queue_restarts += 1;
        }
    }

    /// `aq_ring_queue_stop`: `netif_stop_subqueue` unless already stopped.
    pub fn queue_stop(&mut self) {
        match &self.txq {
            Some(q) => q.stop(),
            None => self.xoff = true,
        }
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

    /// The DMA address slot `idx`'s descriptor carries (`buff->pa`).
    pub fn buf_pa(&self, idx: u32) -> u64 {
        self.buff_ring.get(idx as usize).map_or(0, |b| b.pa)
    }

    /// Read `len` bytes of the buffer slot `idx` points the hardware at
    /// (an RX page window, or the head of the TX packet EOP-slot `idx`
    /// holds).
    pub(crate) fn copy_from_slot(&self, idx: u32, len: usize) -> Vec<u8> {
        let mut out = alloc::vec![0u8; len];
        match self.ring_type {
            AtlRingType::Rx => {
                if let Some(page) = self.rxdata.get(idx as usize).and_then(|r| r.page.as_ref()) {
                    page.read(self.rxdata[idx as usize].pg_off, &mut out);
                }
            }
            AtlRingType::Tx => {
                let held = self
                    .tx_bufs
                    .get(idx as usize)
                    .and_then(Option::as_ref)
                    .map(|t| &t.data);
                let v = match held {
                    Some(AqTxData::XdpPage(f)) => Some(f.to_vec()),
                    Some(AqTxData::XdpFrame(f)) => Some(f.view().to_vec()),
                    _ => None,
                };
                if let Some(v) = v {
                    let n = len.min(v.len());
                    out[..n].copy_from_slice(&v[..n]);
                    return out;
                }
                if let Some((tb, b)) = self
                    .tx_bufs
                    .get(idx as usize)
                    .and_then(Option::as_ref)
                    .and_then(|t| t.buf().map(|b| (t, b)))
                {
                    let off = tb.data_offset().min(b.len());
                    let n = len.min(b.len() - off);
                    for (i, o) in out[..n].iter_mut().enumerate() {
                        // SAFETY: `off + i < b.len()`, inside the packet
                        // buffer.
                        *o = unsafe {
                            core::ptr::read_volatile(b.cpu_ptr_at::<u8>((off + i) as u64))
                        };
                    }
                }
            }
        }
        out
    }

    // ── TX ──────────────────────────────────────────────────────────

    /// `aq_ring_tx_clean`: walk `sw_head` up to `hw_head` (budget
    /// `AQ_CFG_TX_CLEAN_BUDGET`), stopping at a multi-descriptor packet
    /// whose EOP the hardware has not passed yet; at each EOP the
    /// packet is counted and released. Returns `!!budget`. (Only the
    /// PTP TX ring requests timestamps; it is cleaned through
    /// [`AqRing::tx_clean_ts`].)
    pub fn tx_clean(&mut self) -> bool {
        self.tx_clean_ts(None)
    }

    /// [`AqRing::tx_clean`] with Linux's PTP TX timestamp step (lane
    /// ptp): at the EOP of a frame that requested a timestamp
    /// (`request_ts`) and when the backend has `hw_ring_tx_ptp_get_ts`,
    /// a written-back timestamp goes to `aq_ptp_tx_hwtstamp`; none yet
    /// stops the walk (`is_mapped` / `pa` cleared) until
    /// `ptp_ts_deadline`, after which the skb-ring head is dropped
    /// (`aq_ptp_tx_skb_drop_head`) and the packet is freed uncounted.
    pub(crate) fn tx_clean_ts(&mut self, mut ts: Option<TxTsHook<'_>>) -> bool {
        let mut budget = AQ_CFG_TX_CLEAN_BUDGET;
        while budget != 0 && self.sw_head != self.hw_head {
            let head = self.sw_head;
            let buff = self.buff_ring[head as usize];
            if buff.is_mapped
                && buff.is_sop
                && !buff.is_eop
                && buff.eop_index != 0xFFFF
                && !aq_ring_dx_in_range(self.sw_head, u32::from(buff.eop_index), self.hw_head)
            {
                break;
            }
            // (dma_unmap_single / dma_unmap_page: the packet buffer is
            // released with its EOP slot below.)
            if buff.is_eop {
                let mut skb_freed = false;
                if buff.request_ts {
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
                                // Timeout: drain skb_ring head to keep
                                // in sync with buff_ring.
                                (h.event)(TxTsEvent::DropHead);
                                self.buff_ring[head as usize].request_ts = false;
                                self.tx_bufs[head as usize] = None;
                                skb_freed = true;
                            } else {
                                (h.event)(TxTsEvent::Stamp(t));
                            }
                        }
                    }
                }
                if !skb_freed {
                    if let Some(tb) = self.tx_bufs[head as usize].take() {
                        self.stats.tx.packets += 1;
                        self.stats.tx.bytes += u64::from(tb.len);
                        self.tx_free(tb);
                    }
                }
            }
            // out:
            let b = &mut self.buff_ring[head as usize];
            b.pa = 0;
            b.eop_index = 0xFFFF;
            self.sw_head = self.next_dx(self.sw_head);
            budget -= 1;
        }
        budget != 0
    }

    /// `aq_ring_tx_deinit`: release everything still queued.
    pub fn tx_deinit(&mut self) {
        while self.sw_head != self.sw_tail {
            if let Some(tb) = self
                .tx_bufs
                .get_mut(self.sw_head as usize)
                .and_then(Option::take)
            {
                self.tx_free(tb);
            }
            self.sw_head = self.next_dx(self.sw_head);
        }
    }

    /// `dev_kfree_skb_any` of a sent packet: a frame the stack built in a
    /// zero-copy pool buffer gives the buffer back to this ring's pool
    /// (its connection's byte charge and timestamp request go with the
    /// frame); a copy is freed.
    fn tx_free(&self, tb: AqTxBuf) {
        let (AqTxData::Frame(frame), Some(pool)) = (tb.data, self.tx_pool.as_ref()) else {
            return;
        };
        if frame.buf().len() >= pool.buf_len() {
            pool.release(frame.into_parts().0);
        }
    }

    /// Hold `buf` (the copied packet) on EOP slot `eop`.
    pub(crate) fn set_tx_buf(&mut self, eop: u32, buf: AqTxBuf) {
        if let Some(slot) = self.tx_bufs.get_mut(eop as usize) {
            *slot = Some(buf);
        }
    }

    // ── RX ──────────────────────────────────────────────────────────

    /// `aq_rx_checksum`: the skb's checksum verdict for `buff`. Without
    /// `NETIF_F_RXCSUM` nothing is set; a hardware checksum error counts an
    /// RX error and leaves `CHECKSUM_NONE`; a verified IP header is one
    /// `__skb_incr_checksum_unnecessary` (else `CHECKSUM_NONE`) and a
    /// verified TCP / UDP checksum one more, so IP + L4 is
    /// `CHECKSUM_UNNECESSARY` level 1 and either alone level 0 (Linux's
    /// quirk: an IP-header-only verdict is `CHECKSUM_UNNECESSARY` too).
    /// `csum_l3` / `csum_l4` keep the per-layer flags for ring consumers.
    pub fn aq_rx_checksum(
        &mut self,
        features: u64,
        buff: &AqRingBuff,
        meta: &mut narf_net::RxMeta,
    ) {
        if Self::rx_checksum_meta(features, buff, meta) {
            self.stats.rx.errors += 1;
        }
    }

    /// [`AqRing::aq_rx_checksum`]'s verdict on `meta`; `true` for the
    /// hardware checksum error it counts.
    fn rx_checksum_meta(features: u64, buff: &AqRingBuff, meta: &mut narf_net::RxMeta) -> bool {
        if features & netif_f::RXCSUM == 0 {
            return false;
        }
        if buff.is_cso_err {
            // skb->ip_summed = CHECKSUM_NONE.
            meta.csum_level = None;
            return true;
        }
        if buff.is_ip_cso {
            meta.incr_checksum_unnecessary();
            meta.csum_l3 = true;
        } else {
            // skb->ip_summed = CHECKSUM_NONE.
            meta.csum_level = None;
        }
        if buff.is_udp_cso || buff.is_tcp_cso {
            meta.incr_checksum_unnecessary();
            meta.csum_l4 = true;
        }
        false
    }

    /// The `buff` window of slot `i` as a frame buffer (`page_ref_inc`).
    fn frag_of(&self, i: u32) -> Option<AqRxFrag> {
        let r = self.rxdata.get(i as usize)?;
        let page = r.page.clone()?;
        Some(AqRxFrag {
            page,
            off: r.pg_off,
            len: u32::from(self.buff_ring[i as usize].len),
        })
    }

    /// `__aq_ring_rx_clean` (`xdp = false`) / `__aq_ring_xdp_clean`
    /// (`xdp = true`): deliver `sw_head..hw_head` into `out`
    /// (budget-bounded, incrementing `work_done`). A chain is taken only
    /// once the hardware completed it up to EOP (else the walk stops and
    /// retries next poll); a chain with an error, or an LRO chain with a
    /// checksum error, is marked cleaned and counted as one error; a
    /// `next` beyond the ring is `-EIO`. The skb path also stops at a
    /// chain longer than `MAX_SKB_FRAGS` (counting the head split above
    /// `AQ_CFG_RX_HDR_SIZE`); the XDP path counts the frame before its
    /// program runs and aborts a chain `aq_add_rx_fragment` cannot hold.
    /// `qmap` is `AQ_NIC_RING2QMAP(self->idx)`. Without an XDP context the
    /// XDP path only builds skbs (`aq_xdp_build_skb`), as for a ring without
    /// a program.
    pub fn rx_clean(
        &mut self,
        features: u64,
        work_done: &mut i32,
        budget: i32,
        xdp: bool,
        qmap: u16,
        out: &mut Vec<AqRxFrame>,
    ) -> AqResult {
        self.rx_clean_ts(
            features, work_done, budget, xdp, qmap, out, None, None, None,
        )
    }

    /// [`AqRing::rx_clean`] with Linux's PTP-ring step (lane ptp): on the
    /// PTP RX ring `extract_ts` (`aq_ptp_extract_ts`) gets the head
    /// buffer and returns the timestamp-trailer length to take off
    /// `buff->len` and, when that is nonzero, the frame's hardware
    /// timestamp (`skb_hwtstamps`). `xdp_ctx` is what the XDP path's
    /// `aq_xdp_run_prog` reaches; it runs each frame's verdict inside the
    /// loop, as Linux does, so the refill after the clean sees exactly the
    /// page references the verdicts kept (`pg_flips` / `pg_reuses`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rx_clean_ts(
        &mut self,
        features: u64,
        work_done: &mut i32,
        mut budget: i32,
        xdp: bool,
        qmap: u16,
        out: &mut Vec<AqRxFrame>,
        mut extract_ts: Option<&mut ExtractTsFn<'_>>,
        mut xdp_ctx: Option<&mut AqXdpCtx<'_>>,
        mut hw: Option<&mut crate::hw::AqHw>,
    ) -> AqResult {
        while self.sw_head != self.hw_head && budget > 0 {
            let head = self.sw_head;
            let r = self.rx_clean_one(
                head,
                features,
                xdp,
                qmap,
                out,
                extract_ts.as_deref_mut(),
                xdp_ctx.as_deref_mut(),
                hw.as_deref_mut(),
            );
            match r {
                // `goto err_exit`: leave sw_head on this buffer.
                Err(e) => return Err(e),
                Ok(false) => return Ok(()),
                Ok(true) => {}
            }
            self.sw_head = self.next_dx(self.sw_head);
            budget -= 1;
            *work_done += 1;
        }
        Ok(())
    }

    /// One iteration of the clean loop for the buffer at `head`.
    /// `Ok(true)`: advance; `Ok(false)`: stop without advancing
    /// (`err = 0; goto err_exit`).
    #[allow(clippy::too_many_arguments)]
    fn rx_clean_one(
        &mut self,
        head: u32,
        features: u64,
        xdp: bool,
        qmap: u16,
        out: &mut Vec<AqRxFrame>,
        extract_ts: Option<&mut ExtractTsFn<'_>>,
        xdp_ctx: Option<&mut AqXdpCtx<'_>>,
        mut hw: Option<&mut crate::hw::AqHw>,
    ) -> AqResult<bool> {
        let size = self.size;
        if self.buff_ring[head as usize].is_cleaned {
            return Ok(true);
        }
        if !self.buff_ring[head as usize].is_eop {
            let mut frag_cnt = 0u32;
            // There will be an extra fragment.
            if !xdp && u32::from(self.buff_ring[head as usize].len) > AQ_CFG_RX_HDR_SIZE {
                frag_cnt += 1;
            }
            // Chain links are hardware-written (`next_desc_ptr` on an
            // LRO chain): validate each step before following it. A
            // valid link moves strictly forward from the current slot
            // in ring order and lands on a posted descriptor
            // (`sw_head..sw_tail`); the walk is capped at the ring size
            // on both paths (the XDP path had no cap, so a cyclic chain
            // looped in the poll). A link that is merely not completed
            // yet (`hw_head` has not reached it) still waits for the
            // next poll; an invalid link drops the head buffer and
            // counts one error instead of wedging `sw_head` on it.
            let dist = |i: u32| (i + size - self.sw_head) % size;
            let hw_dist = dist(self.hw_head);
            let tail_dist = dist(self.sw_tail);
            let mut b_ = head;
            loop {
                let next_ = u32::from(self.buff_ring[b_ as usize].next);
                frag_cnt += 1;
                if next_ >= size
                    || frag_cnt > size
                    || dist(next_) <= dist(b_)
                    || dist(next_) >= tail_dist
                {
                    self.stats.rx.errors += 1;
                    return Ok(true);
                }
                b_ = next_;
                let is_rsc_completed = dist(b_) < hw_dist;
                if !is_rsc_completed || (!xdp && frag_cnt > MAX_SKB_FRAGS) {
                    return Ok(false);
                }
                let (err_, cso_) = {
                    let b = &self.buff_ring[b_ as usize];
                    (b.is_error, b.is_cso_err)
                };
                let h = &mut self.buff_ring[head as usize];
                h.is_error |= err_;
                h.is_cso_err |= cso_;
                if self.buff_ring[b_ as usize].is_eop {
                    break;
                }
            }
            let h = self.buff_ring[head as usize];
            if h.is_error || (h.is_lro && h.is_cso_err) {
                let mut b_ = head;
                loop {
                    let next_ = u32::from(self.buff_ring[b_ as usize].next);
                    if next_ >= size {
                        return Err(NicError::Io);
                    }
                    b_ = next_;
                    self.buff_ring[b_ as usize].is_cleaned = true;
                    if self.buff_ring[b_ as usize].is_eop {
                        break;
                    }
                }
                self.stats.rx.errors += 1;
                return Ok(true);
            }
        }
        if self.buff_ring[head as usize].is_error {
            self.stats.rx.errors += 1;
            return Ok(true);
        }

        // On the PTP ring `buff->len -= aq_ptp_extract_ts(...)` over the
        // head buffer (the timestamp trailer), its hwtstamp into the frame.
        let is_ptp_ring = self.is_ptp;
        let mut hwtstamp = None;
        if is_ptp_ring {
            if let (Some(extract), Some(hw)) = (extract_ts, hw.as_deref_mut()) {
                let len = self.buff_ring[head as usize].len;
                let mut p = alloc::vec![0u8; usize::from(len)];
                if let Some(r) = self.rxdata.get(head as usize) {
                    if let Some(page) = r.page.as_ref() {
                        page.read(r.pg_off, &mut p);
                    }
                }
                let (trailer, ts) = extract(hw, &p);
                if trailer > 0 {
                    hwtstamp = Some(ts);
                }
                self.buff_ring[head as usize].len = len.saturating_sub(trailer);
            }
        }
        let Some(head_frag) = self.frag_of(head) else {
            // No page behind a completed descriptor: napi_alloc_skb's
            // failure path.
            self.stats.rx.skb_alloc_fails += 1;
            return Err(NicError::NoMemory);
        };
        let mut frame = AqRxFrame {
            head: head_frag,
            frags: Vec::new(),
            meta: narf_net::RxMeta::default(),
            queue: if is_ptp_ring { 0 } else { qmap },
            ring_idx: self.idx,
            xdp,
        };

        if !self.buff_ring[head as usize].is_eop {
            let mut b_ = head;
            loop {
                if xdp && frame.frags.len() as u32 >= MAX_SKB_FRAGS {
                    // aq_add_rx_fragment ran out of frags: aborted.
                    self.stats.rx.packets += 1;
                    self.stats.rx.bytes += frame.len() as u64;
                    self.stats.rx.xdp_aborted += 1;
                    return Ok(true);
                }
                let next_ = u32::from(self.buff_ring[b_ as usize].next);
                b_ = next_;
                if let Some(f) = self.frag_of(b_) {
                    frame.frags.push(f);
                }
                let c = self.buff_ring[b_ as usize];
                self.buff_ring[b_ as usize].is_cleaned = true;
                let h = &mut self.buff_ring[head as usize];
                h.is_ip_cso &= c.is_ip_cso;
                h.is_udp_cso &= c.is_udp_cso;
                h.is_tcp_cso &= c.is_tcp_cso;
                h.is_cso_err |= c.is_cso_err;
                if c.is_eop {
                    break;
                }
            }
        }

        let buff = self.buff_ring[head as usize];
        // The skb fields: its hardware timestamp, the stripped tag
        // (__vlan_hwaccel_put_tag), aq_rx_checksum's verdict and
        // skb_set_hash(skb, rss_hash, is_hash_l4 ? PKT_HASH_TYPE_L4 :
        // PKT_HASH_TYPE_NONE). On the XDP path Linux sets them on the skb an
        // XDP_PASS builds; they are worked out here so the ring consumer's
        // copy carries them, and aq_rx_checksum's error count waits for the
        // skb.
        let mut meta = narf_net::RxMeta {
            timestamp_ns: hwtstamp,
            ..narf_net::RxMeta::default()
        };
        if buff.is_vlan {
            meta.vlan_tag = Some(buff.vlan_rx_tag);
        }
        let cso_err = Self::rx_checksum_meta(features, &buff, &mut meta);
        meta.rx_hash = buff.rss_hash;
        meta.rx_hash_type = if buff.is_hash_l4 {
            narf_net::RxHashType::L4
        } else {
            narf_net::RxHashType::None
        };
        frame.meta = meta;
        let mut skb = true;
        if xdp {
            // aq_xdp_run_prog counts the frame before the program runs.
            self.stats.rx.packets += 1;
            self.stats.rx.bytes += frame.len() as u64;
            let mut ctx = xdp_ctx;
            if let Some(c) = ctx.as_deref_mut() {
                c.mirror(&frame);
            }
            match self.aq_xdp_run_prog(frame, ctx, hw) {
                Some((f, fields)) => {
                    frame = f;
                    skb = fields;
                }
                None => return Ok(true),
            }
        }
        if skb && cso_err {
            // aq_rx_checksum on the skb: a hardware checksum error.
            self.stats.rx.errors += 1;
        }
        if !xdp {
            self.stats.rx.packets += 1;
            self.stats.rx.bytes += frame.len() as u64;
        }
        out.push(frame);
        Ok(true)
    }

    /// `aq_xdp_run_prog(aq_nic, xdp, rx_ring, buff)` for `frame` (counted by
    /// the caller). Without a program on the ring (or without an XDP
    /// context) the skb is built (`aq_xdp_build_skb`, no XDP counter). A
    /// multi-buffer frame under a single-buffer program
    /// (`!prog->aux->xdp_has_frags`) is ABORTED. Otherwise the program runs
    /// on the `xdp_buff` in place — the head window from `data_hard_start`
    /// (`pg_off - page_offset`, `frame_sz = page_offset + frame_max +
    /// tail_size`) with the frags of a chained frame — and its verdict
    /// applies to the resulting window:
    ///
    /// * PASS: `xdp_pass`, the skb is built (returned with its skb fields);
    /// * TX: `xdp_convert_buff_to_frame`, then `aq_nic_xmit_xdpf` on
    ///   `aq_ring_tx[rx_ring->idx]` with the RX pages themselves (the TX
    ///   ring keeps the page references until the clean); `xdp_tx`, or
    ///   ABORTED on `NETDEV_TX_BUSY`;
    /// * REDIRECT: `xdp_do_redirect` (`-EOVERFLOW` without the frame
    ///   headroom, `-EINVAL` / `-EOPNOTSUPP` / `-ENETDOWN` / `-EMSGSIZE` from
    ///   the target) — ABORTED on error, else `xdp_redirect` and the frame
    ///   queued for `xdp_do_flush`; a cpumap redirect is delivered to the
    ///   local stack without the driver's skb fields (`cpu_map_enqueue`,
    ///   NARF's single RX context); a devmap broadcast queues the valid
    ///   ports (`dev_map_enqueue_multi`);
    /// * DROP: `xdp_drop`; anything else ABORTED.
    ///
    /// Returns the skb to deliver and whether the driver's skb fields
    /// apply, or `None` when the frame was consumed (its page references
    /// go back unless TX / REDIRECT kept them, `aq_get_rxpages_xdp`).
    fn aq_xdp_run_prog(
        &mut self,
        mut frame: AqRxFrame,
        ctx: Option<&mut AqXdpCtx<'_>>,
        hw: Option<&mut crate::hw::AqHw>,
    ) -> Option<(AqRxFrame, bool)> {
        use narf_net::bypass::classifier::{self, XdpAction};
        let (Some(prog), Some(ctx)) = (self.xdp_prog.clone(), ctx) else {
            // aq_xdp_build_skb.
            return Some((frame, true));
        };
        // Single buffer XDP program, but packet is multi buffer, aborted.
        if !frame.is_linear() && !prog.xdp_has_frags() {
            self.stats.rx.xdp_aborted += 1;
            return None;
        }
        let page_offset = u32::from(self.page_offset);
        let frame_sz = page_offset + u32::from(self.frame_max) + u32::from(self.tail_size);
        let hard_off = frame.head.off.saturating_sub(page_offset);
        let mut sizes = [0u32; XDP_MAX_FRAGS];
        let (act, data, data_end, nr, converts, info) = {
            // SAFETY: `frame` holds a reference on each page it spans, and
            // the window `[pg_off - page_offset, + frame_sz)` and each frag
            // window belong to this frame's slots only (`aq_get_rxpages`
            // flips past a referenced window), so the hardware does not
            // write them and nothing else aliases them; each page is a
            // different slot's.
            let hard = unsafe { frame.head.page.bytes_mut(hard_off, frame_sz) };
            let headroom = (frame.head.off - hard_off) as usize;
            let mut xb = XdpBuff::new(hard, headroom, frame.head.len as usize);
            xb.queue_index = u32::from(frame.queue);
            for f in &frame.frags {
                // SAFETY: as above.
                let b = unsafe { f.page.bytes_mut(f.off, f.len) };
                with_shared_alloc(|| xb.frags.push(b, f.len));
            }
            let act = classifier::bpf_prog_run_xdp(&prog, ctx.iface, &mut xb);
            let nr = xb.nr_frags();
            for (dst, f) in sizes.iter_mut().zip(xb.frags.frags.iter()).take(nr) {
                *dst = f.size;
            }
            let converts = xb.check_convert_to_frame().is_ok();
            let info = XdpFrameInfo::of(&xb, 0);
            (act, xb.data, xb.data_end, nr, converts, info)
        };
        frame.head.off = hard_off + data as u32;
        frame.head.len = (data_end - data) as u32;
        frame.frags.truncate(nr);
        for (f, &len) in frame.frags.iter_mut().zip(sizes.iter()) {
            f.len = len;
        }
        // xdp_frame->dev_rx, for a frame that leaves as one.
        let info = match act {
            XdpAction::Redirect { .. } | XdpAction::Broadcast => XdpFrameInfo {
                dev_rx: narf_net::iface::port_of(ctx.iface).unwrap_or(0),
                ..info
            },
            _ => info,
        };
        match act {
            XdpAction::Pass => {
                self.stats.rx.xdp_pass += 1;
                Some((frame, true))
            }
            XdpAction::Tx => {
                if !converts {
                    self.stats.rx.xdp_aborted += 1;
                    return None;
                }
                let (Some(tx), Some(hw)) = (ctx.tx.as_deref_mut(), hw) else {
                    // No TX ring at the RX ring's index: NETDEV_TX_BUSY.
                    self.stats.rx.xdp_aborted += 1;
                    return None;
                };
                match crate::nic::aq_nic_xmit_xdpf_ring(ctx.ops, hw, tx, frame) {
                    Ok(()) => self.stats.rx.xdp_tx += 1,
                    // NETDEV_TX_BUSY: aborted, the frame is freed.
                    Err(_) => self.stats.rx.xdp_aborted += 1,
                }
                None
            }
            XdpAction::Redirect { ifindex } => {
                // __xdp_do_redirect_frame: xdp_convert_buff_to_frame failing
                // is -EOVERFLOW, then dev_xdp_enqueue's checks.
                let r = if converts {
                    classifier::xdp_do_redirect(ifindex, frame.len(), !frame.is_linear())
                } else {
                    Err(-75)
                };
                match r.and_then(|t| frame.into_xdp_frame(info).map(|f| (t, f))) {
                    Ok((target, frame)) => {
                        // xdp_do_flush follows once the NIC lock drops.
                        self.stats.rx.xdp_redirect += 1;
                        ctx.out.redirects.push(AqXdpRedirect { target, frame });
                    }
                    Err(_) => self.stats.rx.xdp_aborted += 1,
                }
                None
            }
            XdpAction::RedirectXsk { id } => {
                // __xdp_do_redirect_xsk → __xsk_map_redirect → xsk_rcv: copy
                // mode (Atlantic's pages are MEM_TYPE_PAGE_SHARED), then
                // xdp_return_buff — the frame's page references go here.
                let q = u32::from(frame.queue);
                let r = if frame.is_linear() {
                    classifier::xsk_rcv(id, ctx.iface, q, frame.as_xdp_frame().data)
                } else {
                    classifier::xsk_rcv(id, ctx.iface, q, &frame.to_vec())
                };
                match r {
                    Ok(()) => self.stats.rx.xdp_redirect += 1,
                    Err(_) => self.stats.rx.xdp_aborted += 1,
                }
                None
            }
            XdpAction::RedirectCpu { cpu } => {
                // __xdp_do_redirect_frame: xdp_convert_buff_to_frame
                // (-EOVERFLOW), then cpu_map_enqueue — the frame and its
                // pages go to CPU `cpu`, whose cpumap thread builds the skb
                // (`__xdp_build_skb_from_frame`: no driver fields).
                let info = XdpFrameInfo {
                    dev_rx: narf_net::iface::port_of(ctx.iface).unwrap_or(0),
                    ..info
                };
                let r = if converts {
                    frame
                        .into_xdp_frame(info)
                        .and_then(|f| classifier::cpu_map_enqueue(cpu, f))
                } else {
                    Err(-75)
                };
                match r {
                    Ok(()) => self.stats.rx.xdp_redirect += 1,
                    Err(_) => self.stats.rx.xdp_aborted += 1,
                }
                None
            }
            XdpAction::Broadcast => {
                let mut ports = [0u32; classifier::MAX_XDP_BROADCAST_PORTS];
                let (n, exclude) = classifier::take_xdp_broadcast(&mut ports);
                if !converts {
                    self.stats.rx.xdp_aborted += 1;
                    return None;
                }
                let ingress = if exclude {
                    narf_net::iface::port_of(ctx.iface)
                } else {
                    None
                };
                let targets = classifier::xdp_do_redirect_multi(
                    &ports[..n],
                    ingress,
                    frame.len(),
                    !frame.is_linear(),
                );
                let Ok(xdpf) = frame.into_xdp_frame(info) else {
                    self.stats.rx.xdp_aborted += 1;
                    return None;
                };
                // dev_map_enqueue_multi: n - 1 clones, the frame itself last.
                let (queued, r) = classifier::xdp_enqueue_multi_frames(targets, xdpf);
                for (target, frame) in queued {
                    ctx.out.redirects.push(AqXdpRedirect { target, frame });
                }
                match r {
                    Ok(()) => self.stats.rx.xdp_redirect += 1,
                    Err(_) => self.stats.rx.xdp_aborted += 1,
                }
                None
            }
            XdpAction::Drop => {
                self.stats.rx.xdp_drop += 1;
                None
            }
            XdpAction::Aborted => {
                self.stats.rx.xdp_aborted += 1;
                None
            }
        }
    }

    /// `aq_get_rxpages` for slot `i`: a page still referenced elsewhere
    /// moves to its next window (`pg_flips`) or, used up, is dropped
    /// (`pg_losts`); a page only the ring holds restarts at
    /// `page_offset` (`pg_reuses`); a slot without a page gets a fresh
    /// one (`alloc_fails` when that fails, `-ENOMEM`).
    pub(crate) fn aq_get_rxpages(&mut self, i: u32) -> AqResult {
        let order = u32::from(self.page_order);
        let page_offset = u32::from(self.page_offset);
        let frame_max = u32::from(self.frame_max);
        let tail_size = u32::from(self.tail_size);
        let rxdata = &mut self.rxdata[i as usize];
        if rxdata.page.is_some() {
            // One means the ring is the only user and can reuse.
            if rxdata.page_ref_count() > 1 {
                // Try reuse buffer.
                rxdata.pg_off += frame_max + page_offset + tail_size;
                if rxdata.pg_off + frame_max + tail_size <= PAGE_SIZE << order {
                    self.stats.rx.pg_flips += 1;
                } else {
                    // Buffer exhausted: other users still hold it, so
                    // release it and allocate a new one.
                    aq_free_rxpage(rxdata);
                    self.stats.rx.pg_losts += 1;
                }
            } else {
                rxdata.pg_off = page_offset;
                self.stats.rx.pg_reuses += 1;
            }
        }
        let rxdata = &mut self.rxdata[i as usize];
        if rxdata.page.is_none() {
            // aq_alloc_rxpages (dev_alloc_pages + dma_map_page against
            // the ring's device).
            let page = match self.dma.as_ref() {
                Some(dev) => AqPage::alloc_for(dev, order),
                None => AqPage::alloc(order),
            };
            match page {
                Some(page) => {
                    rxdata.daddr = page.daddr();
                    rxdata.page = Some(page);
                    rxdata.order = order;
                    rxdata.pg_off = page_offset;
                }
                None => {
                    self.stats.rx.alloc_fails += 1;
                    return Err(NicError::NoMemory);
                }
            }
        }
        Ok(())
    }

    /// `aq_ring_rx_fill`: once at least `min(AQ_CFG_RX_REFILL_THRES,
    /// size / 2)` slots are free, give every free slot a `frame_max`
    /// window (`aq_get_rxpages`), advancing `sw_tail`; a page allocation
    /// failure stops at that slot.
    pub fn rx_fill(&mut self) -> AqResult {
        if self.avail_dx() < core::cmp::min(AQ_CFG_RX_REFILL_THRES, self.size / 2) {
            return Ok(());
        }
        let mut i = self.avail_dx();
        while i != 0 {
            i -= 1;
            let tail = self.sw_tail;
            let frame_max = self.frame_max;
            {
                let b = &mut self.buff_ring[tail as usize];
                b.clear_flags();
                b.len = frame_max;
            }
            self.aq_get_rxpages(tail)?;
            self.buff_ring[tail as usize].pa = self.rxdata[tail as usize].aq_buf_daddr();
            self.sw_tail = self.next_dx(self.sw_tail);
        }
        Ok(())
    }

    /// `aq_ring_rx_deinit`: release every page still owned by the ring —
    /// the whole ring, since batched refill leaves cleaned slots holding
    /// their page in the `[sw_tail, sw_head)` gap.
    pub fn rx_deinit(&mut self) {
        if self.buff_ring.is_empty() {
            return;
        }
        for r in self.rxdata.iter_mut() {
            aq_free_rxpage(r);
        }
        self.sw_head = self.sw_tail;
    }

    /// `aq_ring_free`.
    pub fn free(&mut self) {
        self.buff_ring = Vec::new();
        self.rxdata = Vec::new();
        self.tx_bufs = Vec::new();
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
///
/// The block comes from `dma_alloc_coherent(aq_nic_get_dev(aq_nic), ..)`
/// (`dev`, [`ring_dev`]).
pub fn aq_ring_hwts_rx_alloc_on(
    dev: &narf_io::DmaDevice,
    idx: u32,
    size: u32,
    dx_size: u32,
) -> AqResult<AqRing> {
    let mut ring = AqRing::empty(idx, size, dx_size, AtlRingType::Rx);
    let sz = (size * dx_size + crate::hw::AQ_CFG_RXDS_DEF) as usize;
    match narf_io::dma_alloc_coherent(dev, sz, DomainId::DRIVER_0) {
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

/// [`aq_ring_hwts_rx_alloc_on`] for a NIC without a PCI function (the
/// fixture device).
pub fn aq_ring_hwts_rx_alloc(idx: u32, size: u32, dx_size: u32) -> AqResult<AqRing> {
    aq_ring_hwts_rx_alloc_on(&FIXTURE_DMA, idx, size, dx_size)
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
