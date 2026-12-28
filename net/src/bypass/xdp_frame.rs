// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! An owned `struct xdp_frame` — Linux `include/net/xdp.h`
//! (`xdp_convert_buff_to_frame`, `xdp_update_frame_from_buff`,
//! `xdp_get_frame_len`) and `net/core/xdp.c` (`xdp_return_frame`,
//! `xdp_return_frame_rx_napi`, `__xdp_return`, `xdpf_clone`).
//!
//! [`XdpFrame`] is a frame *lent* for one `ndo_xdp_xmit` call: a transmit
//! that takes it must copy. [`XdpFrameBuf`] is the frame *handed over*, as
//! Linux's `xdp_frame` is: the receive buffer's memory (the RX pages and the
//! references on them, `aq_get_rxpages_xdp`) travels with the frame, the
//! target maps it in place at the DMA address the receiving device used,
//! and the memory goes back to its owner — `__xdp_return` by `mem_type` —
//! when the frame is dropped: after the target's TX clean
//! (`xdp_return_frame`), or by the redirect core for a frame the target did
//! not take (`bq_xmit_all` → `xdp_return_frame_rx_napi`).
//!
//! Linux keeps the `xdp_frame` itself in the head buffer's headroom
//! (`data_hard_start`); here the descriptor lives beside the buffer and the
//! headroom it would occupy is accounted the same way (`headroom` excludes
//! `sizeof(struct xdp_frame)`, see [`XDP_FRAME_SIZE`]).
//!
//! This file has no kernel dependencies (the module build compiles it as
//! its own `narf_net::bypass::xdp_frame`); `xdpf_clone`, which allocates a
//! page, is [`super::xdp_dev::xdpf_clone`].
//!
//! The DMA addresses a frame carries are the receiving device's. A target
//! maps them as they are, as the stack's owned frames are mapped in place
//! (`narf_net::Frame`): NARF's RX pages come from the shared DMA address
//! space (`alloc_coherent`), where every device sees the same address. A
//! receive buffer in a per-device IOMMU domain must not be converted.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::xdp_buff::{XdpBuff, XdpFrame, XDP_FRAME_SIZE, XDP_MAX_FRAGS};

/// `enum xdp_mem_type`: where an `xdp_frame`'s memory returns
/// (`__xdp_return`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum XdpMemType {
    /// `MEM_TYPE_PAGE_SHARED`: a page fragment of a page the driver
    /// shares (`page_frag_free`) — Atlantic's RX pages
    /// (`xdp_rxq_info_reg_mem_model(.., MEM_TYPE_PAGE_SHARED, NULL)`).
    PageShared,
    /// `MEM_TYPE_PAGE_ORDER0`: a whole order-0 page (`put_page`), what
    /// `xdpf_clone` allocates.
    PageOrder0,
    /// `MEM_TYPE_PAGE_POOL`: a page-pool page (`page_pool_put_full_page`).
    PagePool,
    /// `MEM_TYPE_XSK_BUFF_POOL`: an AF_XDP UMEM chunk.
    XskBuffPool,
}

/// One piece of an `xdp_frame`: `xdpf->data` / `xdpf->len`, or one
/// `skb_frag_t` of its `skb_shared_info`. `cpu` is the kernel address of
/// the bytes, `dma` the address the device that received them used.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct XdpFrameSeg {
    pub cpu: usize,
    pub dma: u64,
    pub len: u32,
}

/// An owned `struct xdp_frame`.
///
/// The segments name memory `mem` keeps alive and that nothing else reads or
/// writes while the frame exists (the receive path gave it up: Linux's
/// `aq_get_rxpages_xdp` reference, `page_ref_inc` per frag). Dropping the
/// frame drops `mem` — `xdp_return_frame`.
pub struct XdpFrameBuf {
    data: XdpFrameSeg,
    frags: Vec<XdpFrameSeg>,
    /// `xdpf->headroom`: `data - data_hard_start - sizeof(struct
    /// xdp_frame)`.
    pub headroom: u32,
    /// `xdpf->metasize`: the metadata in front of `data`.
    pub metasize: u32,
    /// `xdpf->frame_sz`.
    pub frame_sz: u32,
    /// `xdpf->mem_type`.
    pub mem_type: XdpMemType,
    /// `xdpf->dev_rx`, as [`crate::iface::port_of`] gives it (0: unknown).
    pub dev_rx: u32,
    mem: Option<Box<dyn Send>>,
}

// SAFETY: the segments are plain addresses into memory `mem` (itself `Send`)
// keeps alive; the frame owns that memory exclusively, so moving it to
// another thread moves the only access with it.
unsafe impl Send for XdpFrameBuf {}

impl core::fmt::Debug for XdpFrameBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XdpFrameBuf")
            .field("data", &self.data)
            .field("nr_frags", &self.frags.len())
            .field("headroom", &self.headroom)
            .field("metasize", &self.metasize)
            .field("frame_sz", &self.frame_sz)
            .field("mem_type", &self.mem_type)
            .field("dev_rx", &self.dev_rx)
            .finish()
    }
}

/// What a driver tells [`XdpFrameBuf::from_parts`] about the `xdp_buff` it
/// converts: `xdp_update_frame_from_buff`'s inputs.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct XdpFrameInfo {
    /// `xdp->data - xdp->data_hard_start`.
    pub headroom: u32,
    /// `xdp->data - xdp->data_meta` (0 when none or invalid).
    pub metasize: u32,
    /// `xdp->frame_sz`.
    pub frame_sz: u32,
    /// `xdp->rxq->dev`, as [`crate::iface::port_of`] gives it.
    pub dev_rx: u32,
}

impl XdpFrameInfo {
    /// `xdp_update_frame_from_buff`'s view of `xdp`, received on `dev_rx`.
    pub fn of(xdp: &XdpBuff<'_>, dev_rx: u32) -> Self {
        Self {
            headroom: xdp.data as u32,
            metasize: xdp.metasize() as u32,
            frame_sz: xdp.frame_sz() as u32,
            dev_rx,
        }
    }
}

const ENOSPC: i32 = 28;

impl XdpFrameBuf {
    /// `xdp_convert_buff_to_frame` → `xdp_update_frame_from_buff`: `-ENOSPC`
    /// when the headroom (less the metadata) cannot hold the `xdp_frame`;
    /// else the frame over `data` and `frags`, owning `mem`. `mem` is
    /// dropped on refusal.
    ///
    /// # Safety
    /// Every segment names `len` bytes at `cpu` — and the head segment the
    /// `info.headroom` bytes in front of it as well — that stay valid while
    /// `mem` lives and that nothing else accesses until the frame is
    /// dropped.
    pub unsafe fn from_parts(
        data: XdpFrameSeg,
        frags: Vec<XdpFrameSeg>,
        info: XdpFrameInfo,
        mem_type: XdpMemType,
        mem: Box<dyn Send>,
    ) -> Result<Self, i32> {
        // The frame may be freed by another device or CPU, in any domain.
        narf_memory::debug_assert_shared(frags.as_slice());
        narf_memory::debug_assert_shared(&*mem);
        // Assure headroom is available for storing info.
        if info.headroom.saturating_sub(info.metasize) < XDP_FRAME_SIZE as u32
            || frags.len() > XDP_MAX_FRAGS
        {
            return Err(-ENOSPC);
        }
        Ok(Self {
            data,
            frags,
            headroom: info.headroom - XDP_FRAME_SIZE as u32,
            metasize: info.metasize,
            frame_sz: info.frame_sz,
            mem_type,
            dev_rx: info.dev_rx,
            mem: Some(mem),
        })
    }

    /// `xdpf->data` / `xdpf->len`.
    pub fn data_seg(&self) -> XdpFrameSeg {
        self.data
    }

    /// The `skb_shared_info` frags.
    pub fn frag_segs(&self) -> &[XdpFrameSeg] {
        &self.frags
    }

    /// `xdp_frame_has_frags`.
    pub fn has_frags(&self) -> bool {
        !self.frags.is_empty()
    }

    /// `xdp_get_frame_len`.
    pub fn len(&self) -> usize {
        self.data.len as usize + self.frags.iter().map(|f| f.len as usize).sum::<usize>()
    }

    /// Whether the frame is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The frame lent as an [`XdpFrame`], for a transmit that copies.
    pub fn view(&self) -> XdpFrame<'_> {
        // SAFETY: `from_parts`' contract: the segments are live while `self`
        // is, and nothing writes them; these are shared reads.
        let seg = |s: &XdpFrameSeg| unsafe {
            core::slice::from_raw_parts(s.cpu as *const u8, s.len as usize)
        };
        let mut f = XdpFrame::linear(seg(&self.data));
        let nr = self.frags.len().min(XDP_MAX_FRAGS);
        for (dst, s) in f.frags.iter_mut().zip(self.frags.iter()).take(nr) {
            *dst = seg(s);
        }
        f.nr_frags = nr;
        f
    }

    /// The metadata in front of `data` (`xdpf->data - xdpf->metasize`).
    pub fn meta(&self) -> &[u8] {
        let n = self.metasize as usize;
        // SAFETY: `from_parts` checked the headroom holds the metadata, and
        // the converted buffer's headroom is part of the memory `mem` keeps.
        unsafe { core::slice::from_raw_parts((self.data.cpu - n) as *const u8, n) }
    }

    /// The bytes from `data_hard_start` to the end of the linear data:
    /// the headroom (the `xdp_frame`'s room and the metadata included) and
    /// `[data, data + len)` — what `xdpf_clone` copies.
    pub fn hard_start_and_data(&self) -> &[u8] {
        let n = self.headroom as usize + XDP_FRAME_SIZE;
        // SAFETY: `from_parts`' contract covers the headroom in front of
        // `data` as well as the data.
        unsafe {
            core::slice::from_raw_parts(
                (self.data.cpu - n) as *const u8,
                n + self.data.len as usize,
            )
        }
    }

    /// A linear frame over memory that already holds a copy laid out as
    /// [`Self::hard_start_and_data`] describes (`xdpf_clone`'s new page):
    /// `data` is `headroom + sizeof(struct xdp_frame)` bytes into it.
    ///
    /// # Safety
    /// As [`Self::from_parts`]; `data.cpu` is at least `headroom +
    /// XDP_FRAME_SIZE` bytes into the memory.
    pub unsafe fn from_clone(
        data: XdpFrameSeg,
        headroom: u32,
        metasize: u32,
        frame_sz: u32,
        mem_type: XdpMemType,
        dev_rx: u32,
        mem: Box<dyn Send>,
    ) -> Self {
        Self {
            data,
            frags: Vec::new(),
            headroom,
            metasize,
            frame_sz,
            mem_type,
            dev_rx,
            mem: Some(mem),
        }
    }

    /// `xdp_return_frame`: the memory goes back to its owner.
    pub fn xdp_return_frame(self) {
        drop(self);
    }
}

impl Drop for XdpFrameBuf {
    /// `__xdp_return(.., mem_type)` for the head and each frag: the owner
    /// the memory came from takes it back.
    fn drop(&mut self) {
        self.mem.take();
    }
}
