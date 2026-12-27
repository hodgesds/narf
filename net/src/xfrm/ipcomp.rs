// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2003 James Morris <jmorris@intercode.com.au>
// Copyright (c) 2003-2025 Herbert Xu <herbert@gondor.apana.org.au>
// Copyright (C) 2003 David S. Miller (davem@redhat.com)
// Copyright (C)2003,2004 USAGI/WIDE Project
// Copyright (c) 2023 Google, LLC. <ardb@kernel.org>
// Linux sources for portions of this file:
// - net/xfrm/xfrm_ipcomp.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_ipcomp.c
//   Original authors: James Morris, Herbert Xu
// - net/ipv4/ipcomp.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/ipcomp.c
//   Original authors: James Morris
// - net/ipv6/ipcomp6.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv6/ipcomp6.c
//   Original authors: Mitsuru KANDA (USAGI/WIDE Project)
// - net/ipv4/xfrm4_tunnel.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/xfrm4_tunnel.c
//   Original authors: David S. Miller
// - net/ipv6/xfrm6_tunnel.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv6/xfrm6_tunnel.c
//   Original authors: Mitsuru KANDA, YOSHIFUJI Hideaki (USAGI/WIDE Project)
// - crypto/deflate.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/deflate.c
//   Original authors: James Morris, Ard Biesheuvel, Herbert Xu
// Modified for NARF. Attribution updated 2026-12-16.
// License texts are in the repository LICENSES directory.

//! IP Payload Compression (RFC 3173, RFC 2394 deflate), Linux
//! `xfrm_ipcomp.c` with `ipcomp.c` / `ipcomp6.c`, and the IPIP /
//! IPv6-in-IPv6 tunnel SAs of `xfrm4_tunnel.c` / `xfrm6_tunnel.c`.
//!
//! Output compresses the payload (the transport data, or the whole inner
//! packet in tunnel mode) when it is at least the algorithm's threshold
//! long and the result plus the 4-byte IPComp header is no longer than
//! the payload; otherwise the packet goes out as it is, with no IPComp
//! header (RFC 3173 §2.2). The receiver of such a tunnel-mode packet sees
//! plain IPIP / IPv6-in-IPv6, which a kernel-owned tunnel SA (one per
//! peer, shared by its IPComp SAs, `tunnel_users`) decapsulates so the
//! inbound policy check finds it on the security path.
//!
//! Input decompresses into at most [`IPCOMP_SCRATCH_SIZE`] bytes and
//! drops a packet whose data does not decompress, would grow past that
//! bound, or does not grow by at least the header's length.
//!
//! The compressor sits behind [`Compressor`] so an asynchronous
//! compression API can replace it; [`Deflate`] is raw deflate (RFC 1951)
//! with Linux's parameters: default level, a 2 KiB window (`windowBits`
//! -11), so a Linux peer, which inflates with that window, can read it.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_lib::sync::SharedRegistryLock;

use super::state::{StateConfig, XfrmState, EINVAL};
use super::uapi::*;
use super::Mib;

/// `sizeof(struct ip_comp_hdr)`: next header, flags, CPI.
pub const IPCOMP_HDR_LEN: usize = 4;
/// `IPCOMP_SCRATCH_SIZE`: the most a packet may decompress to.
pub const IPCOMP_SCRATCH_SIZE: usize = 65400;
/// `1 << DEFLATE_DEF_WINBITS`.
const DEFLATE_WINDOW: usize = 2048;
/// `Z_DEFAULT_COMPRESSION`.
const DEFLATE_LEVEL: u8 = 6;
const ENOMEM: i32 = 12;

/// Why a compressor refused (`-ENOSPC` / `-EINVAL`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CompError {
    /// The result would not fit in the output bound.
    NoSpace,
    /// Malformed or truncated input.
    Invalid,
}

/// A synchronous compression transform: what the xfrm layer needs of
/// `crypto_acomp`.
pub trait Compressor: Send + Sync {
    /// The crypto API name (`"deflate"`).
    fn name(&self) -> &'static str;
    /// Compress all of `src` into at most `dst_max` bytes.
    fn compress(&self, src: &[u8], dst_max: usize) -> Result<Vec<u8>, CompError>;
    /// Decompress the stream in `src` into at most `dst_max` bytes. The
    /// stream must end (a final block); bytes after it are ignored.
    fn decompress(&self, src: &[u8], dst_max: usize) -> Result<Vec<u8>, CompError>;
}

/// Raw deflate (`crypto/deflate.c`).
#[derive(Debug)]
pub struct Deflate;

impl Compressor for Deflate {
    fn name(&self) -> &'static str {
        "deflate"
    }

    fn compress(&self, src: &[u8], dst_max: usize) -> Result<Vec<u8>, CompError> {
        use miniz_oxide::deflate::core::{
            compress_to_output, CompressorOxide, TDEFLFlush, TDEFLStatus,
        };
        use miniz_oxide::DataFormat;
        // `Box::default` builds the compressor (a 64 KiB LZ buffer) in
        // its heap allocation, off the kernel stack.
        let mut c = Box::<CompressorOxide>::default();
        c.set_format_and_level(DataFormat::Raw, DEFLATE_LEVEL);
        let mut out = Vec::with_capacity(dst_max.min(src.len()));
        // A full flush after every window's worth of input empties the
        // dictionary, so no match reaches further back than the 2 KiB a
        // `windowBits` -11 inflater keeps.
        let mut chunks = src.chunks(DEFLATE_WINDOW).peekable();
        loop {
            let chunk = chunks.next().unwrap_or(&[]);
            let last = chunks.peek().is_none();
            let flush = if last {
                TDEFLFlush::Finish
            } else {
                TDEFLFlush::Full
            };
            let mut over = false;
            let (status, used) = compress_to_output(&mut c, chunk, flush, |b| {
                if out.len() + b.len() > dst_max {
                    over = true;
                    return false;
                }
                out.extend_from_slice(b);
                true
            });
            if over {
                return Err(CompError::NoSpace);
            }
            match status {
                TDEFLStatus::Done if last && used == chunk.len() => return Ok(out),
                TDEFLStatus::Okay if !last && used == chunk.len() => {}
                _ => return Err(CompError::Invalid),
            }
        }
    }

    fn decompress(&self, src: &[u8], dst_max: usize) -> Result<Vec<u8>, CompError> {
        use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
        use miniz_oxide::inflate::TINFLStatus;
        // SAFETY: `DecompressorOxide` (miniz_oxide 0.8.9) holds integers, arrays
        // of them, also inside `HuffmanTable`, and the `State` enum, whose `Start`
        // variant is 0, so zero bytes are the value `Default::default()` makes.
        let mut d = unsafe { narf_lib::zeroed::zeroed_box::<DecompressorOxide>() };
        // All of the input at once and a flat output buffer: one call
        // either ends the stream, runs out of room or fails. One spare
        // byte lets a stream of exactly `dst_max` bytes reach its end
        // code; a byte written there is one too many.
        let mut out = alloc::vec![0u8; dst_max + 1];
        let (status, _, n) = decompress(
            &mut d,
            src,
            &mut out,
            0,
            inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        match status {
            TINFLStatus::Done if n <= dst_max => {
                out.truncate(n);
                Ok(out)
            }
            TINFLStatus::Done | TINFLStatus::HasMoreOutput => Err(CompError::NoSpace),
            _ => Err(CompError::Invalid),
        }
    }
}

static DEFLATE: Deflate = Deflate;

/// `crypto_alloc_acomp`: the compressors NARF has. Linux 7.3 has
/// `deflate` only; `lzs` and `lzjh` are in the algorithm table without an
/// implementation.
pub fn alloc(name: &str) -> Option<&'static dyn Compressor> {
    match name {
        "deflate" => Some(&DEFLATE),
        _ => None,
    }
}

/// `xfrm_calg_list`'s probe (`crypto_has_acomp`): an SA naming an
/// algorithm without a compressor is refused with `-ENOSYS`.
pub fn available(name: &str) -> bool {
    alloc(name).is_some()
}

/// `calg_desc->uinfo.comp.threshold`: the smallest payload compressed.
pub fn threshold(name: &str) -> Option<usize> {
    match name {
        "deflate" | "lzs" => Some(90),
        "lzjh" => Some(50),
        _ => None,
    }
}

/// The IPComp part of an SA (`struct ipcomp_data`, `x->tunnel`).
pub struct IpcompData {
    pub threshold: usize,
    pub tfm: &'static dyn Compressor,
    tunnel: SharedRegistryLock<Option<TunnelRef>>,
}

impl core::fmt::Debug for IpcompData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IpcompData")
            .field("threshold", &self.threshold)
            .field("tfm", &self.tfm.name())
            .finish_non_exhaustive()
    }
}

impl IpcompData {
    /// The tunnel SA (tunnel mode), while attached.
    pub fn tunnel(&self) -> Option<Arc<XfrmState>> {
        self.tunnel.lock().as_ref().map(|t| t.0.clone())
    }

    /// `xfrm_state_delete_tunnel` when the SA is deleted.
    pub(crate) fn delete_tunnel(&self) {
        let t = self.tunnel.lock().take();
        drop(t);
    }
}

/// One `tunnel_users` reference to a tunnel SA. The SA is deleted when
/// only its own reference is left (`xfrm_state_delete_tunnel`); an IPComp
/// SA that never got into the SAD drops its reference with it.
struct TunnelRef(Arc<XfrmState>);

impl Drop for TunnelRef {
    fn drop(&mut self) {
        let t = &self.0;
        if t.tunnel_users.fetch_sub(1, Ordering::AcqRel) == 2 {
            if let Some(n) = super::net_if_exists(t.net_ns_id) {
                n.state_delete(t);
            }
        }
    }
}

/// `ipcomp4_init_state` / `ipcomp6_init_state` with `ipcomp_init_state`
/// for the SA `cfg` describes (`sel` its selector after defaults):
/// transport or tunnel mode, no encapsulation, a compressor; tunnel mode
/// attaches the tunnel SA, creating it when the peer has none.
pub(crate) fn init_state(
    net_ns_id: u64,
    cfg: &StateConfig,
    sel: &Selector,
) -> Result<IpcompData, i32> {
    let p = &cfg.info;
    if !matches!(p.mode, XFRM_MODE_TRANSPORT | XFRM_MODE_TUNNEL) {
        return Err(EINVAL);
    }
    let c = cfg.comp.as_ref().ok_or(EINVAL)?;
    if cfg.encap.is_some() {
        return Err(EINVAL);
    }
    let tfm = alloc(&c.name).ok_or(ENOMEM)?;
    let threshold = threshold(&c.name).ok_or(EINVAL)?;
    let data = IpcompData {
        threshold,
        tfm,
        tunnel: SharedRegistryLock::new(None),
    };
    if p.mode == XFRM_MODE_TUNNEL {
        let t = tunnel_attach(net_ns_id, cfg, sel)?;
        *data.tunnel.lock() = Some(t);
    }
    Ok(data)
}

/// `ipip_init_state` / `xfrm6_tunnel_init_state`.
pub(crate) fn tunnel_init_state(cfg: &StateConfig) -> Result<(), i32> {
    if cfg.info.mode != XFRM_MODE_TUNNEL || cfg.encap.is_some() {
        return Err(EINVAL);
    }
    Ok(())
}

/// The IPv4 tunnel SA's SPI: the peer's address (`props.saddr.a4`).
fn v4_spi(a: &XAddr) -> u32 {
    u32::from_be_bytes([a[0], a[1], a[2], a[3]])
}

/// `ipcomp_tunnel_attach` / `ipcomp6_tunnel_attach`.
fn tunnel_attach(net_ns_id: u64, cfg: &StateConfig, sel: &Selector) -> Result<TunnelRef, i32> {
    let p = &cfg.info;
    let n = super::net(net_ns_id);
    let mark = cfg.mark.v & cfg.mark.m;
    let found = if p.family == AF_INET {
        n.state_lookup(&p.id.daddr, v4_spi(&p.saddr), IPPROTO_IPIP, AF_INET, mark)
    } else {
        match spi6_lookup(net_ns_id, &p.saddr) {
            0 => None,
            spi => n.state_lookup(&p.id.daddr, spi, IPPROTO_IPV6, AF_INET6, mark),
        }
    };
    let t = match found {
        Some(t) => t,
        None => {
            let t = tunnel_create(net_ns_id, cfg, sel).ok_or(EINVAL)?;
            n.state_insert(&t);
            t
        }
    };
    t.tunnel_users.fetch_add(1, Ordering::AcqRel);
    Ok(TunnelRef(t))
}

/// `ipcomp_tunnel_create` / `ipcomp6_tunnel_create`: the tunnel SA,
/// holding its own `tunnel_users` reference.
fn tunnel_create(net_ns_id: u64, cfg: &StateConfig, sel: &Selector) -> Option<Arc<XfrmState>> {
    let p = &cfg.info;
    let v4 = p.family == AF_INET;
    let (proto, spi, x6spi) = if v4 {
        (IPPROTO_IPIP, v4_spi(&p.saddr), None)
    } else {
        let r = Spi6Ref::alloc(net_ns_id, &p.saddr)?;
        (IPPROTO_IPV6, r.spi, Some(r))
    };
    let info = UsersaInfo {
        sel: *sel,
        id: XfrmId {
            daddr: p.id.daddr,
            spi,
            proto,
        },
        saddr: p.saddr,
        family: p.family,
        mode: p.mode,
        flags: if v4 { p.flags } else { 0 },
        ..UsersaInfo::default()
    };
    let t = XfrmState::build(
        net_ns_id,
        StateConfig {
            info,
            mark: cfg.mark,
            if_id: cfg.if_id,
            extra_flags: if v4 { cfg.extra_flags } else { 0 },
            replay_thresh: Some(0),
            etimer_thresh: Some(0),
            x6spi,
            ..StateConfig::default()
        },
    )
    .ok()?;
    t.tunnel_users.store(1, Ordering::Release);
    Some(t)
}

// ── `xfrm6_tunnel_spi`: one SPI per IPv6 peer address ─────────────────

const XFRM6_TUNNEL_SPI_MIN: u32 = 1;
const XFRM6_TUNNEL_SPI_MAX: u32 = 0xffff_ffff;

struct Spi6Table {
    /// `(namespace, address)` → `(spi, refcnt)`.
    by_addr: BTreeMap<(u64, XAddr), (u32, u32)>,
    by_spi: BTreeSet<(u64, u32)>,
    /// `xfrm6_tn->spi`: the last SPI handed out.
    last: BTreeMap<u64, u32>,
}

static SPI6: SharedRegistryLock<Spi6Table> = SharedRegistryLock::new(Spi6Table {
    by_addr: BTreeMap::new(),
    by_spi: BTreeSet::new(),
    last: BTreeMap::new(),
});

/// `xfrm6_tunnel_spi_lookup`: the SPI of the IPv6 tunnel SA from
/// `addr`, 0 when there is none.
pub fn spi6_lookup(net_ns_id: u64, addr: &XAddr) -> u32 {
    SPI6.lock()
        .by_addr
        .get(&(net_ns_id, *addr))
        .map_or(0, |e| e.0)
}

/// A reference to an address's tunnel SPI, held by the IPv6 tunnel SA
/// (`xfrm6_tunnel_destroy` frees it).
#[derive(Debug)]
pub struct Spi6Ref {
    net_ns_id: u64,
    addr: XAddr,
    spi: u32,
}

impl Spi6Ref {
    /// `xfrm6_tunnel_alloc_spi`: the address's SPI, or the next free one
    /// after the last handed out. `None` when every SPI is taken.
    fn alloc(net_ns_id: u64, addr: &XAddr) -> Option<Self> {
        let mut t = SPI6.lock();
        if let Some(e) = t.by_addr.get_mut(&(net_ns_id, *addr)) {
            e.1 += 1;
            return Some(Self {
                net_ns_id,
                addr: *addr,
                spi: e.0,
            });
        }
        let last = t.last.get(&net_ns_id).copied().unwrap_or(0);
        let start = if !(XFRM6_TUNNEL_SPI_MIN..XFRM6_TUNNEL_SPI_MAX).contains(&last) {
            XFRM6_TUNNEL_SPI_MIN
        } else {
            last + 1
        };
        let spi = (start..=XFRM6_TUNNEL_SPI_MAX)
            .chain(XFRM6_TUNNEL_SPI_MIN..start)
            .find(|&s| !t.by_spi.contains(&(net_ns_id, s)))?;
        t.last.insert(net_ns_id, spi);
        t.by_spi.insert((net_ns_id, spi));
        t.by_addr.insert((net_ns_id, *addr), (spi, 1));
        Some(Self {
            net_ns_id,
            addr: *addr,
            spi,
        })
    }
}

impl Drop for Spi6Ref {
    /// `xfrm6_tunnel_free_spi`.
    fn drop(&mut self) {
        let mut t = SPI6.lock();
        let key = (self.net_ns_id, self.addr);
        let Some(e) = t.by_addr.get_mut(&key) else {
            return;
        };
        e.1 -= 1;
        if e.1 == 0 {
            let spi = e.0;
            t.by_addr.remove(&key);
            t.by_spi.remove(&(self.net_ns_id, spi));
        }
    }
}

// ── packets ──────────────────────────────────────────────────────────

/// The SPI an IPComp header carries (`xfrm_parse_spi`: the 16-bit CPI).
pub fn cpi_spi(hdr: &[u8]) -> Option<u32> {
    (hdr.len() >= IPCOMP_HDR_LEN).then(|| u32::from(u16::from_be_bytes([hdr[2], hdr[3]])))
}

/// `ipcomp_input` on the IPComp header and data `hdr`: the next header
/// and the decompressed payload. The flags are not looked at (RFC 3173
/// §2.3: ignored on receipt).
pub(crate) fn input(x: &XfrmState, hdr: &[u8]) -> Result<(u8, Vec<u8>), Mib> {
    let d = x.ipcomp.as_ref().ok_or(Mib::InStateProtoError)?;
    if hdr.len() < IPCOMP_HDR_LEN {
        return Err(Mib::InHdrError);
    }
    let data = &hdr[IPCOMP_HDR_LEN..];
    let out = d
        .tfm
        .decompress(data, IPCOMP_SCRATCH_SIZE)
        .map_err(|_| Mib::InStateProtoError)?;
    // `ipcomp_input_done2`: what does not grow by the header was not
    // worth compressing and is refused.
    if out.len() < data.len() + IPCOMP_HDR_LEN {
        return Err(Mib::InStateProtoError);
    }
    x.account(out.len());
    Ok((hdr[0], out))
}

/// `ipcomp_output` for `payload` behind next header `nexthdr`: the
/// IPComp header and the compressed data, or `None` to send the payload
/// unchanged — shorter than the threshold, or not shrinking by more than
/// the header (a compressor error, `-ENOSPC` included, does the same).
pub(crate) fn output(x: &XfrmState, nexthdr: u8, payload: &[u8]) -> Option<Vec<u8>> {
    let d = x.ipcomp.as_ref()?;
    if payload.len() < d.threshold {
        return None;
    }
    let budget = payload.len().checked_sub(IPCOMP_HDR_LEN)?;
    let c = d.tfm.compress(payload, budget).ok()?;
    let cpi = (x.spi() as u16).to_be_bytes();
    let mut out = Vec::with_capacity(IPCOMP_HDR_LEN + c.len());
    out.extend_from_slice(&[nexthdr, 0, cpi[0], cpi[1]]);
    out.extend_from_slice(&c);
    Some(out)
}
