// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `struct xdp_buff` / `struct xdp_frame` as a native-XDP driver builds them
//! (Linux `include/net/xdp.h`, the multi-buffer helpers of
//! `net/core/filter.c`).
//!
//! A driver that runs XDP itself hands its program the receive buffer in
//! place: `[data_hard_start, data_hard_start + frame_sz)` of the head page
//! window with the packet at `[data, data_end)`, and — for a frame the
//! hardware chained over several descriptors — the rest of the packet as
//! `skb_shared_info` frags (`aq_add_rx_fragment`, `xdp_buff_set_frags_flag`).
//! A program loaded with `BPF_F_XDP_HAS_FRAGS` sees those frags unlinearised:
//! `bpf_xdp_get_buff_len`, `bpf_xdp_load_bytes` / `bpf_xdp_store_bytes` and
//! `bpf_xdp_adjust_tail` reach past the linear part. The free functions here
//! ([`xdp_adjust_head`], [`xdp_adjust_tail`], [`xdp_load_bytes`],
//! [`xdp_store_bytes`], [`xdp_buff_len`]) are those helpers' Linux semantics
//! over the buffer's parts, so `narf-bpf`'s interpreter and [`XdpBuff`]'s
//! methods share them.
//!
//! Linux keeps `skb_shared_info` in the head buffer's tailroom; here the frag
//! list lives beside the buffer ([`XdpFrags`]), and the tailroom Linux
//! reserves for it ([`XDP_SKB_SHARED_INFO_SIZE`]) is still taken off
//! `frame_sz` so `xdp_data_hard_end` — the bound `bpf_xdp_adjust_tail` grows
//! to — is Linux's. Nothing here allocates: the helpers run inside a program.

use alloc::vec::Vec;

/// `sizeof(struct xdp_frame)` (64-bit): `bpf_xdp_adjust_head` keeps this much
/// of the headroom (`xdp_frame_end`) and `xdp_convert_buff_to_frame` needs it.
pub const XDP_FRAME_SIZE: usize = 40;

/// `SKB_DATA_ALIGN(sizeof(struct skb_shared_info))` (64-bit,
/// `MAX_SKB_FRAGS` 17): the tailroom `xdp_data_hard_end` reserves.
pub const XDP_SKB_SHARED_INFO_SIZE: usize = 320;

/// `ETH_HLEN`: the least a packet may shrink to (`bpf_xdp_adjust_head`,
/// `bpf_xdp_adjust_tail`).
pub const XDP_ETH_HLEN: usize = 14;

/// `MAX_SKB_FRAGS`.
pub const XDP_MAX_FRAGS: usize = 17;

const EINVAL: i32 = 22;
const EFAULT: i32 = 14;
const EACCES: i32 = 13;
const ENOSPC: i32 = 28;
const EOPNOTSUPP: i32 = 95;
const ENODATA: i32 = 61;

/// `ENOTSUPP` (524, kernel-internal): `bpf_xdp_adjust_meta` on a buffer
/// whose driver prepared it without metadata room
/// (`xdp_data_meta_unsupported`).
pub const ENOTSUPP: i32 = 524;

/// `type_max(typeof_member(struct skb_shared_info, meta_len))`: the most
/// metadata `xdp_metalen_invalid` allows.
pub const XDP_META_MAX: usize = 255;

// ── RX metadata (`xdp_metadata_ops`) ────────────────────────────────

/// `enum netdev_xdp_rx_metadata` (`NETDEV_A_DEV_XDP_RX_METADATA_FEATURES`).
pub const NETDEV_XDP_RX_METADATA_TIMESTAMP: u64 = 1;
pub const NETDEV_XDP_RX_METADATA_HASH: u64 = 2;
pub const NETDEV_XDP_RX_METADATA_VLAN_TAG: u64 = 4;

/// `enum xdp_rss_hash_type` bits (`include/net/xdp.h`).
pub const XDP_RSS_L3_IPV4: u32 = 1 << 0;
pub const XDP_RSS_L3_IPV6: u32 = 1 << 1;
pub const XDP_RSS_L3_DYNHDR: u32 = 1 << 2;
pub const XDP_RSS_L4: u32 = 1 << 3;
pub const XDP_RSS_L4_TCP: u32 = 1 << 4;
pub const XDP_RSS_L4_UDP: u32 = 1 << 5;
pub const XDP_RSS_L4_SCTP: u32 = 1 << 6;
pub const XDP_RSS_L4_IPSEC: u32 = 1 << 7;
pub const XDP_RSS_L4_ICMP: u32 = 1 << 8;
/// The combined `XDP_RSS_TYPE_*` values drivers report.
pub const XDP_RSS_TYPE_NONE: u32 = 0;
pub const XDP_RSS_TYPE_L2: u32 = XDP_RSS_TYPE_NONE;
pub const XDP_RSS_TYPE_L3_IPV4: u32 = XDP_RSS_L3_IPV4;
pub const XDP_RSS_TYPE_L3_IPV6: u32 = XDP_RSS_L3_IPV6;
pub const XDP_RSS_TYPE_L3_IPV6_EX: u32 = XDP_RSS_L3_IPV6 | XDP_RSS_L3_DYNHDR;
pub const XDP_RSS_TYPE_L4_IPV4_TCP: u32 = XDP_RSS_L3_IPV4 | XDP_RSS_L4 | XDP_RSS_L4_TCP;
pub const XDP_RSS_TYPE_L4_IPV4_UDP: u32 = XDP_RSS_L3_IPV4 | XDP_RSS_L4 | XDP_RSS_L4_UDP;
pub const XDP_RSS_TYPE_L4_IPV6_TCP: u32 = XDP_RSS_L3_IPV6 | XDP_RSS_L4 | XDP_RSS_L4_TCP;
pub const XDP_RSS_TYPE_L4_IPV6_UDP: u32 = XDP_RSS_L3_IPV6 | XDP_RSS_L4 | XDP_RSS_L4_UDP;
pub const XDP_RSS_TYPE_L4_IPV6_TCP_EX: u32 = XDP_RSS_TYPE_L4_IPV6_TCP | XDP_RSS_L3_DYNHDR;
pub const XDP_RSS_TYPE_L4_IPV6_UDP_EX: u32 = XDP_RSS_TYPE_L4_IPV6_UDP | XDP_RSS_L3_DYNHDR;

/// One `xdp_metadata_ops` answer for a frame.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum XdpMetaVal<T> {
    /// The driver has no such op: the kfunc's default, `-EOPNOTSUPP`.
    #[default]
    Unsupported,
    /// The op ran and found nothing for this frame: `-ENODATA`.
    NoData,
    /// The op's result.
    Value(T),
}

impl<T: Copy> XdpMetaVal<T> {
    /// The kfunc's return: 0 with the value, or `-EOPNOTSUPP` / `-ENODATA`.
    pub fn get(&self) -> Result<T, i32> {
        match *self {
            XdpMetaVal::Unsupported => Err(-EOPNOTSUPP),
            XdpMetaVal::NoData => Err(-ENODATA),
            XdpMetaVal::Value(v) => Ok(v),
        }
    }
}

/// What the receiving driver's `xdp_metadata_ops` answer for the frame an
/// `xdp_buff` holds — the device-bound kfuncs `bpf_xdp_metadata_rx_hash`
/// (`xmo_rx_hash`: hash and `enum xdp_rss_hash_type`),
/// `bpf_xdp_metadata_rx_timestamp` (`xmo_rx_timestamp`, ns) and
/// `bpf_xdp_metadata_rx_vlan_tag` (`xmo_rx_vlan_tag`: TPID in network byte
/// order, TCI in host order). Linux resolves the kfunc to the driver's op at
/// load time and the op reads the descriptor behind the `xdp_buff`; here the
/// driver answers before the run (the descriptor cannot change during it)
/// and the interpreter reads the answer. The default is a driver without
/// `xdp_metadata_ops`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct XdpRxMeta {
    pub hash: XdpMetaVal<(u32, u32)>,
    pub timestamp: XdpMetaVal<u64>,
    pub vlan_tag: XdpMetaVal<(u16, u16)>,
}

impl XdpRxMeta {
    /// `NETDEV_XDP_RX_METADATA_*` of the ops this answer comes from.
    pub fn features(&self) -> u64 {
        let mut f = 0;
        if self.timestamp != XdpMetaVal::Unsupported {
            f |= NETDEV_XDP_RX_METADATA_TIMESTAMP;
        }
        if self.hash != XdpMetaVal::Unsupported {
            f |= NETDEV_XDP_RX_METADATA_HASH;
        }
        if self.vlan_tag != XdpMetaVal::Unsupported {
            f |= NETDEV_XDP_RX_METADATA_VLAN_TAG;
        }
        f
    }
}

// ── frags ───────────────────────────────────────────────────────────

/// The `skb_shared_info` frags of an `xdp_buff`, as the helpers reach them.
pub trait XdpFragOps {
    /// `xdp_buff_has_frags`.
    fn has_frags(&self) -> bool;
    /// `sinfo->nr_frags`.
    fn nr_frags(&self) -> usize;
    /// `skb_frag_size(&sinfo->frags[i])`.
    fn frag_len(&self, i: usize) -> usize;
    /// Frag `i`'s buffer from its offset, as far as it may grow, and its size.
    fn frag_mut(&mut self, i: usize) -> Option<(&mut [u8], &mut u32)>;
    /// Release the last frag (`__xdp_return` of an emptied one).
    fn pop_frag(&mut self);
    /// `xdp_buff_clear_frags_flag`.
    fn clear_frags_flag(&mut self);
    /// `xdp->rxq->frag_size` (0: the queue registered none).
    fn rxq_frag_size(&self) -> u32;
}

/// A linear buffer's (absent) frags.
#[derive(Debug, Default)]
pub struct NoFrags;

impl XdpFragOps for NoFrags {
    fn has_frags(&self) -> bool {
        false
    }
    fn nr_frags(&self) -> usize {
        0
    }
    fn frag_len(&self, _: usize) -> usize {
        0
    }
    fn frag_mut(&mut self, _: usize) -> Option<(&mut [u8], &mut u32)> {
        None
    }
    fn pop_frag(&mut self) {}
    fn clear_frags_flag(&mut self) {}
    fn rxq_frag_size(&self) -> u32 {
        0
    }
}

/// One `skb_frag_t` of a multi-buffer frame: `size` bytes at the start of
/// `buf`, which reaches as far as the frag may grow
/// (`rxq->frag_size - skb_frag_off % rxq->frag_size`).
#[derive(Debug)]
pub struct XdpFrag<'a> {
    pub buf: &'a mut [u8],
    pub size: u32,
}

/// `skb_shared_info` as XDP sees it: the frags, the frags flag and the
/// receive queue's `frag_size` (0 when the driver registered none,
/// `xdp_rxq_info_reg`: no frag tail growth).
#[derive(Debug, Default)]
pub struct XdpFrags<'a> {
    pub frags: Vec<XdpFrag<'a>>,
    /// `xdp_buff_has_frags`.
    pub has_frags: bool,
    /// `rxq->frag_size`.
    pub frag_size: u32,
}

impl<'a> XdpFrags<'a> {
    /// `aq_add_rx_fragment`'s `skb_frag_fill_page_desc` +
    /// `xdp_buff_set_frags_flag`: append a frag. The program reads the list
    /// from its own domain: a driver that calls this in
    /// `narf_lib::sync::with_shared_alloc` spares it a copy. (Not done here,
    /// since loadable modules compile this file for themselves.)
    pub fn push(&mut self, buf: &'a mut [u8], size: u32) {
        self.frags.push(XdpFrag { buf, size });
        self.has_frags = true;
    }
}

impl XdpFragOps for XdpFrags<'_> {
    fn has_frags(&self) -> bool {
        self.has_frags
    }
    fn nr_frags(&self) -> usize {
        if self.has_frags {
            self.frags.len()
        } else {
            0
        }
    }
    fn frag_len(&self, i: usize) -> usize {
        self.frags.get(i).map_or(0, |f| f.size as usize)
    }
    fn frag_mut(&mut self, i: usize) -> Option<(&mut [u8], &mut u32)> {
        self.frags.get_mut(i).map(|f| (&mut *f.buf, &mut f.size))
    }
    fn pop_frag(&mut self) {
        self.frags.pop();
    }
    fn clear_frags_flag(&mut self) {
        self.has_frags = false;
    }
    fn rxq_frag_size(&self) -> u32 {
        self.frag_size
    }
}

/// `sinfo->xdp_frags_size`.
pub fn xdp_frags_size(frags: &dyn XdpFragOps) -> usize {
    (0..frags.nr_frags()).map(|i| frags.frag_len(i)).sum()
}

// ── the helpers ─────────────────────────────────────────────────────

/// `xdp_get_buff_len`: the linear part plus `xdp_frags_size`.
pub fn xdp_buff_len(data: usize, data_end: usize, frags: &dyn XdpFragOps) -> usize {
    data_end.saturating_sub(data) + xdp_frags_size(frags)
}

/// `xdp_get_metalen`: the metadata in front of `data`, 0 when the buffer's
/// metadata is invalid (`data_meta > data`).
pub fn xdp_metalen(data: usize, data_meta: usize) -> usize {
    data.saturating_sub(data_meta)
}

/// `xdp_metalen_invalid`: not a multiple of 4, or above `meta_len`'s range.
pub fn xdp_metalen_invalid(metalen: usize) -> bool {
    metalen % 4 != 0 || metalen > XDP_META_MAX
}

/// `bpf_xdp_adjust_head(xdp, offset)`: `data` moves by `offset`, staying at
/// or above `data_hard_start + sizeof(struct xdp_frame)` plus the metadata
/// and at least `ETH_HLEN` below `data_end`; else `-EINVAL`, nothing moved.
/// The metadata moves with `data` (`memmove`), and `data_meta` by
/// `offset` whether or not it is valid. Offsets are from `data_hard_start`.
pub fn xdp_adjust_head(
    hard: &mut [u8],
    data: &mut usize,
    data_meta: &mut usize,
    data_end: usize,
    offset: i32,
) -> i32 {
    let metalen = xdp_metalen(*data, *data_meta);
    let data_start = XDP_FRAME_SIZE + metalen;
    let Some(new) = data.checked_add_signed(offset as isize) else {
        return -EINVAL;
    };
    if new < data_start || new + XDP_ETH_HLEN > data_end {
        return -EINVAL;
    }
    let meta = data_meta.wrapping_add_signed(offset as isize);
    if metalen != 0 {
        hard.copy_within(*data_meta..*data_meta + metalen, meta);
    }
    *data_meta = meta;
    *data = new;
    0
}

/// `bpf_xdp_adjust_meta(xdp, offset)`: `-ENOTSUPP` without metadata room
/// (`xdp_data_meta_unsupported`); `-EINVAL` when `data_meta + offset` falls
/// below `data_hard_start + sizeof(struct xdp_frame)` or past `data`;
/// `-EACCES` for a metadata length `xdp_metalen_invalid` refuses; else
/// `data_meta` moves.
pub fn xdp_adjust_meta(data_meta: &mut usize, data: usize, offset: i32) -> i32 {
    if *data_meta > data {
        return -ENOTSUPP;
    }
    let Some(meta) = data_meta.checked_add_signed(offset as isize) else {
        return -EINVAL;
    };
    if meta < XDP_FRAME_SIZE || meta > data {
        return -EINVAL;
    }
    if xdp_metalen_invalid(data - meta) {
        return -EACCES;
    }
    *data_meta = meta;
    0
}

/// `bpf_xdp_adjust_tail(xdp, offset)` over `hard` (`frame_sz` bytes from
/// `data_hard_start`). A multi-buffer frame shrinks from its last frags
/// (`bpf_xdp_frags_shrink_tail`: `-EINVAL` past `xdp_get_buff_len -
/// ETH_HLEN`, emptied frags released, the linear part trimmed once none is
/// left) and grows its last frag within `rxq->frag_size`
/// (`bpf_xdp_frags_increase_tail`: `-EOPNOTSUPP` without one or above
/// `frame_sz`, `-EINVAL` past the tailroom). A linear frame's `data_end`
/// stays within `xdp_data_hard_end` and at least `ETH_HLEN` past `data`
/// (`-EINVAL`); grown bytes are zeroed.
pub fn xdp_adjust_tail(
    hard: &mut [u8],
    data: usize,
    data_end: &mut usize,
    frags: &mut dyn XdpFragOps,
    offset: i32,
) -> i32 {
    if frags.has_frags() {
        if offset < 0 {
            return frags_shrink_tail(data, data_end, frags, offset.unsigned_abs() as usize);
        }
        return frags_increase_tail(hard.len(), frags, offset as usize);
    }
    let hard_end = hard.len().saturating_sub(XDP_SKB_SHARED_INFO_SIZE);
    let Some(new) = data_end.checked_add_signed(offset as isize) else {
        return -EINVAL;
    };
    // Notice that xdp_data_hard_end have reserved some tailroom.
    if new > hard_end {
        return -EINVAL;
    }
    if new < data + XDP_ETH_HLEN {
        return -EINVAL;
    }
    // Clear memory area on grow, can contain uninit kernel memory.
    if new > *data_end {
        hard[*data_end..new].fill(0);
    }
    *data_end = new;
    0
}

/// `bpf_xdp_frags_increase_tail`.
fn frags_increase_tail(frame_sz: usize, frags: &mut dyn XdpFragOps, offset: usize) -> i32 {
    let frag_size = frags.rxq_frag_size() as usize;
    if frag_size == 0 || frag_size > frame_sz {
        return -EOPNOTSUPP;
    }
    let last = frags.nr_frags().wrapping_sub(1);
    let Some((buf, size)) = frags.frag_mut(last) else {
        return -EINVAL;
    };
    let tailroom = buf.len().saturating_sub(*size as usize);
    if offset > tailroom {
        return -EINVAL;
    }
    let at = *size as usize;
    buf[at..at + offset].fill(0);
    *size += offset as u32;
    0
}

/// `bpf_xdp_frags_shrink_tail`.
fn frags_shrink_tail(
    data: usize,
    data_end: &mut usize,
    frags: &mut dyn XdpFragOps,
    mut offset: usize,
) -> i32 {
    let len = xdp_buff_len(data, *data_end, frags);
    if offset as isize > len as isize - XDP_ETH_HLEN as isize {
        return -EINVAL;
    }
    while offset > 0 && frags.nr_frags() > 0 {
        let last = frags.nr_frags() - 1;
        let Some((_, size)) = frags.frag_mut(last) else {
            break;
        };
        let shrink = offset.min(*size as usize);
        offset -= shrink;
        // bpf_xdp_shrink_data: an emptied frag is released.
        if shrink == *size as usize {
            frags.pop_frag();
        } else {
            *size -= shrink as u32;
        }
    }
    if frags.nr_frags() == 0 {
        frags.clear_frags_flag();
        *data_end -= offset;
    }
    0
}

/// `bpf_xdp_pointer`'s checks: `-EFAULT` past 0xffff, `-EINVAL` past
/// `xdp_get_buff_len`.
fn check_range(data: usize, data_end: usize, frags: &dyn XdpFragOps, off: u32, len: u32) -> i32 {
    if off > 0xffff || len > 0xffff {
        return -EFAULT;
    }
    if off as usize + len as usize > xdp_buff_len(data, data_end, frags) {
        return -EINVAL;
    }
    0
}

/// `bpf_xdp_copy_buf`'s walk: `f(piece, at)` for each piece of
/// `[off, off + len)` of the packet — linear part first, then each frag —
/// where `at` is the piece's offset into the caller's buffer.
fn walk(
    hard: &mut [u8],
    data: usize,
    data_end: usize,
    frags: &mut dyn XdpFragOps,
    mut off: usize,
    mut len: usize,
    mut f: impl FnMut(&mut [u8], usize),
) {
    let nr = frags.nr_frags();
    let mut at = 0usize;
    let mut part_off = 0usize;
    let mut idx = 0usize;
    loop {
        let part: &mut [u8] = if idx == 0 {
            &mut hard[data..data_end]
        } else {
            match frags.frag_mut(idx - 1) {
                Some((buf, size)) => &mut buf[..*size as usize],
                None => break,
            }
        };
        let part_len = part.len();
        if off < part_off + part_len {
            let copy_off = off - part_off;
            let copy_len = len.min(part_len - copy_off);
            f(&mut part[copy_off..copy_off + copy_len], at);
            off += copy_len;
            len -= copy_len;
            at += copy_len;
        }
        if len == 0 || idx == nr {
            break;
        }
        part_off += part_len;
        idx += 1;
    }
}

/// `bpf_xdp_load_bytes(xdp, offset, buf, len)`: `bpf_xdp_pointer`'s checks,
/// then the copy across the linear part and the frags.
pub fn xdp_load_bytes(
    hard: &mut [u8],
    data: usize,
    data_end: usize,
    frags: &mut dyn XdpFragOps,
    offset: u32,
    buf: &mut [u8],
) -> i32 {
    let r = check_range(data, data_end, frags, offset, buf.len() as u32);
    if r != 0 {
        return r;
    }
    let n = buf.len();
    walk(
        hard,
        data,
        data_end,
        frags,
        offset as usize,
        n,
        |part, at| buf[at..at + part.len()].copy_from_slice(part),
    );
    0
}

/// `bpf_xdp_store_bytes(xdp, offset, buf, len)`: as [`xdp_load_bytes`], into
/// the packet.
pub fn xdp_store_bytes(
    hard: &mut [u8],
    data: usize,
    data_end: usize,
    frags: &mut dyn XdpFragOps,
    offset: u32,
    buf: &[u8],
) -> i32 {
    let r = check_range(data, data_end, frags, offset, buf.len() as u32);
    if r != 0 {
        return r;
    }
    walk(
        hard,
        data,
        data_end,
        frags,
        offset as usize,
        buf.len(),
        |part, at| {
            let n = part.len();
            part.copy_from_slice(&buf[at..at + n])
        },
    );
    0
}

// ── the buffer ──────────────────────────────────────────────────────

/// `struct xdp_buff`: the head buffer from `data_hard_start` (`hard.len()` is
/// `frame_sz`), the packet's `[data, data_end)` offsets in it, `data_meta`
/// (`data + 1` when the driver left no metadata room), the frags, and the
/// driver's metadata answers for the frame.
#[derive(Debug)]
pub struct XdpBuff<'a> {
    pub hard: &'a mut [u8],
    pub data: usize,
    pub data_end: usize,
    /// `xdp->data_meta`; past `data` (`xdp_set_data_meta_invalid`) when the
    /// buffer has no metadata support.
    pub data_meta: usize,
    pub frags: XdpFrags<'a>,
    /// `rxq->queue_index`.
    pub queue_index: u32,
    /// The receiving driver's `xdp_metadata_ops` for this frame.
    pub rx_meta: XdpRxMeta,
}

impl<'a> XdpBuff<'a> {
    /// `xdp_init_buff(frame_sz = hard.len())` + `xdp_prepare_buff(headroom,
    /// len, meta_valid = false)`.
    pub fn new(hard: &'a mut [u8], headroom: usize, len: usize) -> Self {
        Self::prepare(hard, headroom, len, false)
    }

    /// `xdp_init_buff(frame_sz = hard.len())` + `xdp_prepare_buff(headroom,
    /// len, meta_valid)`: `data_meta = data` with metadata room, else
    /// `data + 1`.
    pub fn prepare(hard: &'a mut [u8], headroom: usize, len: usize, meta_valid: bool) -> Self {
        let data = headroom.min(hard.len());
        let data_end = (data + len).min(hard.len());
        Self {
            hard,
            data,
            data_end,
            data_meta: if meta_valid { data } else { data + 1 },
            frags: XdpFrags::default(),
            queue_index: 0,
            rx_meta: XdpRxMeta::default(),
        }
    }

    /// `xdp_get_metalen`.
    pub fn metasize(&self) -> usize {
        xdp_metalen(self.data, self.data_meta)
    }

    /// `[data_meta, data)`.
    pub fn meta(&self) -> &[u8] {
        &self.hard[self.data - self.metasize()..self.data]
    }

    /// `bpf_xdp_adjust_meta`.
    pub fn adjust_meta(&mut self, offset: i32) -> i32 {
        xdp_adjust_meta(&mut self.data_meta, self.data, offset)
    }

    /// `frame_sz`.
    pub fn frame_sz(&self) -> usize {
        self.hard.len()
    }

    /// `xdp_data_hard_end(xdp) - data_hard_start`.
    pub fn hard_end(&self) -> usize {
        self.hard.len().saturating_sub(XDP_SKB_SHARED_INFO_SIZE)
    }

    /// `xdp->data_end - xdp->data`.
    pub fn linear_len(&self) -> usize {
        self.data_end.saturating_sub(self.data)
    }

    /// `[data, data_end)`.
    pub fn linear(&self) -> &[u8] {
        &self.hard[self.data..self.data_end]
    }

    /// `[data, data_end)`, writable.
    pub fn linear_mut(&mut self) -> &mut [u8] {
        &mut self.hard[self.data..self.data_end]
    }

    /// `xdp_buff_has_frags`.
    pub fn has_frags(&self) -> bool {
        self.frags.has_frags
    }

    /// `sinfo->nr_frags`.
    pub fn nr_frags(&self) -> usize {
        self.frags.nr_frags()
    }

    /// `xdp_get_buff_len`.
    pub fn buff_len(&self) -> usize {
        xdp_buff_len(self.data, self.data_end, &self.frags)
    }

    /// `bpf_xdp_adjust_head`.
    pub fn adjust_head(&mut self, offset: i32) -> i32 {
        xdp_adjust_head(
            self.hard,
            &mut self.data,
            &mut self.data_meta,
            self.data_end,
            offset,
        )
    }

    /// `bpf_xdp_adjust_tail`.
    pub fn adjust_tail(&mut self, offset: i32) -> i32 {
        xdp_adjust_tail(
            self.hard,
            self.data,
            &mut self.data_end,
            &mut self.frags,
            offset,
        )
    }

    /// `bpf_xdp_load_bytes`.
    pub fn load_bytes(&mut self, offset: u32, buf: &mut [u8]) -> i32 {
        xdp_load_bytes(
            self.hard,
            self.data,
            self.data_end,
            &mut self.frags,
            offset,
            buf,
        )
    }

    /// `bpf_xdp_store_bytes`.
    pub fn store_bytes(&mut self, offset: u32, buf: &[u8]) -> i32 {
        xdp_store_bytes(
            self.hard,
            self.data,
            self.data_end,
            &mut self.frags,
            offset,
            buf,
        )
    }

    /// The packet's bytes, linearised (a copy; not for use inside a program).
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_frame().to_vec()
    }

    /// `xdp_update_frame_from_buff`'s checks for `xdp_convert_buff_to_frame`:
    /// `-ENOSPC` when the headroom less the metadata cannot hold the
    /// `xdp_frame` or `data_end` passed `xdp_data_hard_end` (a driver
    /// without reserved tailroom).
    pub fn check_convert_to_frame(&self) -> Result<(), i32> {
        if self.data - self.metasize() < XDP_FRAME_SIZE || self.data_end > self.hard_end() {
            return Err(-ENOSPC);
        }
        Ok(())
    }

    /// The frame this buffer converts to (`xdp_convert_buff_to_frame`), as a
    /// transmit sees it.
    pub fn as_frame(&self) -> XdpFrame<'_> {
        let mut frags: [&[u8]; XDP_MAX_FRAGS] = [&[]; XDP_MAX_FRAGS];
        let nr = self.frags.nr_frags().min(XDP_MAX_FRAGS);
        for (dst, f) in frags.iter_mut().zip(self.frags.frags.iter()).take(nr) {
            *dst = &f.buf[..f.size as usize];
        }
        XdpFrame {
            data: self.linear(),
            frags,
            nr_frags: nr,
        }
    }
}

/// `struct xdp_frame` as `ndo_xdp_xmit` reads it: `xdpf->data` /
/// `xdpf->len`, and with `xdp_frame_has_frags` the `skb_shared_info` frags.
#[derive(Copy, Clone, Debug)]
pub struct XdpFrame<'a> {
    pub data: &'a [u8],
    pub frags: [&'a [u8]; XDP_MAX_FRAGS],
    pub nr_frags: usize,
}

impl<'a> XdpFrame<'a> {
    /// A single-buffer frame.
    pub fn linear(data: &'a [u8]) -> Self {
        Self {
            data,
            frags: [&[]; XDP_MAX_FRAGS],
            nr_frags: 0,
        }
    }

    /// `xdp_frame_has_frags`.
    pub fn has_frags(&self) -> bool {
        self.nr_frags != 0
    }

    /// The frags.
    pub fn frags(&self) -> &[&'a [u8]] {
        &self.frags[..self.nr_frags.min(XDP_MAX_FRAGS)]
    }

    /// `xdp_get_frame_len`.
    pub fn len(&self) -> usize {
        self.data.len() + self.frags().iter().map(|f| f.len()).sum::<usize>()
    }

    /// Whether the frame is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The frame's bytes, linearised (a copy).
    pub fn to_vec(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.len());
        v.extend_from_slice(self.data);
        for f in self.frags() {
            v.extend_from_slice(f);
        }
        v
    }
}
