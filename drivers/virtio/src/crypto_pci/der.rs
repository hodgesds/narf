// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/rsa_helper.c,
// crypto/ecdsa.c, drivers/crypto/virtio/virtio_crypto_akcipher_algs.c.
// Linux kernel credits: see LICENSES.md.

//! The few DER shapes the AKCIPHER service speaks (VirtIO 1.3 draft
//! §5.9.7.2.1.5, §5.9.7.8): the modulus of a PKCS#1 `RSAPublicKey` /
//! `RSAPrivateKey`, and the RFC 3279 `Ecdsa-Sig-Value` the device
//! verifies, against the crypto API's raw `r ‖ s`.

use alloc::vec::Vec;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;

/// One TLV: `(tag, value, rest)`.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&l0, b) = b.split_first()?;
    let (len, b) = if l0 < 0x80 {
        (l0 as usize, b)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 3 || b.len() < n {
            return None;
        }
        let len = b[..n].iter().fold(0usize, |a, &x| (a << 8) | x as usize);
        (len, &b[n..])
    };
    if b.len() < len {
        return None;
    }
    Some((tag, &b[..len], &b[len..]))
}

fn expect(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (t, v, rest) = tlv(b)?;
    (t == tag).then_some((v, rest))
}

/// A DER INTEGER's magnitude without leading zero bytes.
fn unsigned(v: &[u8]) -> &[u8] {
    let skip = v.iter().take_while(|&&x| x == 0).count();
    &v[skip..]
}

/// Bytes of the RSA modulus in a PKCS#1 `RSAPublicKey` (`private` =
/// false) or `RSAPrivateKey` (`private` = true) — the length raw RSA
/// pads its input and output to (Linux `rsa_max_size`).
pub fn rsa_modulus_len(der: &[u8], private: bool) -> Option<usize> {
    let (seq, _) = expect(der, SEQUENCE)?;
    let seq = if private {
        let (_version, rest) = expect(seq, INTEGER)?;
        rest
    } else {
        seq
    };
    let (n, _) = expect(seq, INTEGER)?;
    let n = unsigned(n);
    (!n.is_empty()).then_some(n.len())
}

fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
}

fn push_tlv(out: &mut Vec<u8>, tag: u8, v: &[u8]) {
    out.push(tag);
    push_len(out, v.len());
    out.extend_from_slice(v);
}

/// A non-negative INTEGER from big-endian `mag`.
fn push_uint(out: &mut Vec<u8>, mag: &[u8]) {
    let m = unsigned(mag);
    let mut v = Vec::with_capacity(m.len() + 1);
    if m.is_empty() || m[0] & 0x80 != 0 {
        v.push(0);
    }
    v.extend_from_slice(m);
    push_tlv(out, INTEGER, &v);
}

/// `Ecdsa-Sig-Value` from the crypto API's `r ‖ s`.
pub fn ecdsa_sig_der(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() || raw.len() % 2 != 0 {
        return None;
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    let mut body = Vec::with_capacity(raw.len() + 6);
    push_uint(&mut body, r);
    push_uint(&mut body, s);
    let mut out = Vec::with_capacity(body.len() + 3);
    push_tlv(&mut out, SEQUENCE, &body);
    Some(out)
}

/// `r ‖ s`, each left-padded to `n` bytes, from an `Ecdsa-Sig-Value`.
pub fn ecdsa_sig_raw(der: &[u8], n: usize) -> Option<Vec<u8>> {
    let (seq, rest) = expect(der, SEQUENCE)?;
    if !rest.is_empty() {
        return None;
    }
    let (r, seq) = expect(seq, INTEGER)?;
    let (s, seq) = expect(seq, INTEGER)?;
    if !seq.is_empty() {
        return None;
    }
    let (r, s) = (unsigned(r), unsigned(s));
    if r.len() > n || s.len() > n {
        return None;
    }
    let mut out = alloc::vec![0u8; 2 * n];
    out[n - r.len()..n].copy_from_slice(r);
    out[2 * n - s.len()..].copy_from_slice(s);
    Some(out)
}
