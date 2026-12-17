// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2002 USAGI/WIDE Project
// Copyright (C) 2016 secunet Security Networks AG
// Linux sources for portions of this file:
// - net/ipv4/esp4.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/esp4.c
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/net/ipv4/esp4.c
// - net/ipv6/esp6.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv6/esp6.c
//   Original authors: USAGI/WIDE Project (Mitsuru KANDA, Kazunori
//   MIYAZAWA), Kunihiro Ishiguro
// - net/ipv4/esp4_offload.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/esp4_offload.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
// Modified for NARF. Attribution updated 2026-12-17.
// License texts are in the repository LICENSES directory.

//! ESP (RFC 4303) over an SA's [`super::algo::EspCrypto`]: the
//! protocol part of `esp_output` / `esp_input` shared by IPv4 and IPv6.
//! Headers, modes and encapsulation are [`super::output`]'s and
//! [`super::input`]'s.
//!
//! Output: `SPI ‖ seq ‖ IV ‖ E(payload ‖ TFC zeros ‖ 1, 2, … ‖ padlen ‖
//! next header) ‖ ICV`, the encrypted part aligned to the cipher block
//! rounded up to 4 bytes (`esp_output_fill_trailer`). With ESN the high
//! sequence half is authenticated but not sent (RFC 4303 §2.2.1).
//!
//! Input: replay check before the ICV is verified, recheck and window
//! advance after (RFC 4303 §3.4.3), trailer checks of
//! `esp_remove_trailer`.

use alloc::vec::Vec;

use super::replay::ReplayError;
use super::state::XfrmState;
use super::uapi::*;
use super::Mib;

/// ESP header: SPI and sequence number.
pub const ESP_HDR_LEN: usize = 8;

/// `esp_output` for `payload` whose protocol is `nexthdr`; `tfclen`
/// zero bytes of traffic-flow-confidentiality padding go after it
/// (RFC 4303 §2.7). Returns the ESP header and body.
pub fn output(x: &XfrmState, nexthdr: u8, payload: &[u8], tfclen: usize) -> Result<Vec<u8>, Mib> {
    let esp = x.esp.as_ref().ok_or(Mib::OutStateProtoError)?;
    let (hi, lo, due) = {
        let mut d = x.dynm.lock();
        let (hi, lo) = d.replay.next_output().ok_or(Mib::OutStateSeqError)?;
        (hi, lo, d.replay_update_due())
    };
    if due {
        super::netlink::notify_aevent(x.net_ns_id, x, XFRM_AE_CR);
    }
    let blk = esp.block.max(4);
    let clen = (payload.len() + 2 + tfclen).div_ceil(blk) * blk;
    let plen = clen - payload.len() - tfclen;
    let mut plain = Vec::with_capacity(clen);
    plain.extend_from_slice(payload);
    plain.resize(payload.len() + tfclen, 0);
    for i in 0..plen - 2 {
        plain.push((i + 1) as u8);
    }
    plain.push((plen - 2) as u8);
    plain.push(nexthdr);
    let spi = x.spi();
    let body = esp
        .seal(spi, lo, x.esn().then_some(hi), &plain)
        .map_err(|_| Mib::OutStateProtoError)?;
    let mut out = Vec::with_capacity(ESP_HDR_LEN + body.len());
    out.extend_from_slice(&spi.to_be_bytes());
    out.extend_from_slice(&lo.to_be_bytes());
    out.extend_from_slice(&body);
    x.account(payload.len());
    Ok(out)
}

/// `esp_xmit` for a crypto-offloaded SA (`esp_output_head` without
/// `esp_output_tail`): the ESP packet the device encrypts, `SPI ‖ seq ‖
/// IV ‖ payload ‖ 1, 2, … ‖ padlen ‖ next header ‖ ICV room`, with the
/// payload and trailer in the clear and the ICV room zeroed. The 8-byte
/// IV is the 64-bit sequence number (`xo->seq`), big-endian. No TFC
/// padding: such SAs are not offloaded.
pub(crate) fn output_hw(x: &XfrmState, nexthdr: u8, payload: &[u8]) -> Result<Vec<u8>, Mib> {
    let esp = x.esp.as_ref().ok_or(Mib::OutStateProtoError)?;
    let (hi, lo, due) = {
        let mut d = x.dynm.lock();
        let (hi, lo) = d.replay.next_output().ok_or(Mib::OutStateSeqError)?;
        (hi, lo, d.replay_update_due())
    };
    // `xfrm_replay_overflow_offload_esn`.
    super::device::state_advance_esn(x);
    if due {
        super::netlink::notify_aevent(x.net_ns_id, x, XFRM_AE_CR);
    }
    let seq64 = (u64::from(if x.esn() { hi } else { 0 }) << 32) | u64::from(lo);
    let blk = esp.block.max(4);
    let clen = (payload.len() + 2).div_ceil(blk) * blk;
    let plen = clen - payload.len();
    let mut out = Vec::with_capacity(ESP_HDR_LEN + esp.iv_len + clen + esp.icv_len);
    out.extend_from_slice(&x.spi().to_be_bytes());
    out.extend_from_slice(&lo.to_be_bytes());
    if esp.iv_len != 8 {
        return Err(Mib::OutStateProtoError);
    }
    out.extend_from_slice(&seq64.to_be_bytes());
    out.extend_from_slice(payload);
    for i in 0..plen - 2 {
        out.push((i + 1) as u8);
    }
    out.push((plen - 2) as u8);
    out.push(nexthdr);
    out.resize(out.len() + esp.icv_len, 0);
    x.account(payload.len());
    Ok(out)
}

/// The bytes ESP adds around a payload of `len` (`esp4_get_mtu`'s
/// inverse): header, IV, worst-case padding and ICV.
pub fn overhead(x: &XfrmState, len: usize) -> usize {
    match &x.esp {
        Some(e) => {
            let blk = e.block.max(4);
            let clen = (len + 2).div_ceil(blk) * blk;
            ESP_HDR_LEN + e.iv_len + (clen - len) + e.icv_len
        }
        None => 0,
    }
}

/// The SPI and sequence number of an ESP packet.
pub fn spi_seq(esp: &[u8]) -> Option<(u32, u32)> {
    if esp.len() < ESP_HDR_LEN {
        return None;
    }
    Some((rd_be32(esp, 0), rd_be32(esp, 4)))
}

/// `esp_input` + `esp_input_done2` for the SA the SPI named: returns the
/// next header and the payload. Errors name the counter to bump.
pub fn input(x: &XfrmState, esp: &[u8]) -> Result<(u8, Vec<u8>), Mib> {
    let crypto = x.esp.as_ref().ok_or(Mib::InStateProtoError)?;
    let (spi, seq) = spi_seq(esp).ok_or(Mib::InHdrError)?;
    let body = &esp[ESP_HDR_LEN..];
    if body.len() <= crypto.iv_len {
        return Err(Mib::InHdrError);
    }
    let seq_hi = {
        let mut d = x.dynm.lock();
        match d.replay.check(seq) {
            Ok(()) => {}
            Err(e) => {
                count_replay(&mut d.stats, e);
                return Err(Mib::InStateSeqError);
            }
        }
        d.replay.seqhi(seq)
    };
    let plain = match crypto.open(spi, seq, x.esn().then_some(seq_hi), body) {
        Ok(p) => p,
        Err(_) => {
            let mut d = x.dynm.lock();
            d.stats.integrity_failed = d.stats.integrity_failed.wrapping_add(1);
            return Err(Mib::InStateProtoError);
        }
    };
    input_done(x, esp.len(), seq, seq_hi, plain)
}

/// `xfrm_input` with `CRYPTO_DONE` and `CRYPTO_SUCCESS` (the device
/// verified and decrypted `esp` in place): the replay check, then
/// `esp_input_done2` strips the IV, the ICV and the trailer.
pub(crate) fn input_hw(x: &XfrmState, esp: &[u8]) -> Result<(u8, Vec<u8>), Mib> {
    let crypto = x.esp.as_ref().ok_or(Mib::InStateProtoError)?;
    let (_, seq) = spi_seq(esp).ok_or(Mib::InHdrError)?;
    let body = &esp[ESP_HDR_LEN..];
    let seq_hi = {
        let mut d = x.dynm.lock();
        if let Err(e) = d.replay.check(seq) {
            count_replay(&mut d.stats, e);
            return Err(Mib::InStateSeqError);
        }
        d.replay.seqhi(seq)
    };
    let n = body.len();
    if n < crypto.iv_len + crypto.icv_len {
        return Err(Mib::InStateProtoError);
    }
    let plain = body[crypto.iv_len..n - crypto.icv_len].to_vec();
    input_done(x, esp.len(), seq, seq_hi, plain)
}

/// `esp_remove_trailer` and the window advance after the ICV check.
fn input_done(
    x: &XfrmState,
    esp_len: usize,
    seq: u32,
    seq_hi: u32,
    plain: Vec<u8>,
) -> Result<(u8, Vec<u8>), Mib> {
    // `esp_remove_trailer` (`-EINVAL`, counted as a protocol error)
    // before `xfrm_input` advances the window.
    let n = plain.len();
    if n < 2 {
        return Err(Mib::InStateProtoError);
    }
    let padlen = usize::from(plain[n - 2]);
    let nexthdr = plain[n - 1];
    if padlen + 2 >= n {
        return Err(Mib::InStateProtoError);
    }
    let due = {
        let mut d = x.dynm.lock();
        if let Err(e) = d.replay.recheck(seq, seq_hi) {
            count_replay(&mut d.stats, e);
            return Err(Mib::InStateSeqError);
        }
        d.replay.advance(seq);
        d.replay_update_due()
    };
    // `xfrm_replay_advance_esn` → `xfrm_dev_state_advance_esn`.
    super::device::state_advance_esn(x);
    if due {
        super::netlink::notify_aevent(x.net_ns_id, x, XFRM_AE_CR);
    }
    let mut plain = plain;
    plain.truncate(n - 2 - padlen);
    x.account(esp_len);
    Ok((nexthdr, plain))
}

/// `XFRM_INC_STATS` plus the per-state counters of
/// `xfrm_replay_check_*`.
fn count_replay(stats: &mut Stats, e: ReplayError) {
    match e {
        ReplayError::Window => stats.replay_window = stats.replay_window.wrapping_add(1),
        ReplayError::Replayed => stats.replay = stats.replay.wrapping_add(1),
        ReplayError::Invalid => {}
    }
}

/// [`count_replay`] for the AH path.
pub(crate) fn count_replay_err(stats: &mut Stats, e: ReplayError) {
    count_replay(stats, e);
}
