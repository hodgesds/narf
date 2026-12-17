// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2003 Jana Saout <jana@saout.de>
// Copyright (C) 2004 Clemens Fruhwirth <clemens@endorphin.org>
// Copyright (C) 2006-2020 Red Hat, Inc. All rights reserved.
// Copyright (C) 2013-2020 Milan Broz <gmazyland@gmail.com>
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/md/dm-crypt.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/md/dm-crypt.c
//   Original authors: Jana Saout, Clemens Fruhwirth, Red Hat, Inc., Milan Broz
//   (crypt_iv_tcw_whitening, crypt_iv_elephant, diffuser_a/b_encrypt/_decrypt)
// Related Linux source (v7.3-rc4): lib/crc/crc32-main.c.
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The data-dependent parts of dm-crypt's legacy IV generators, kept free
//! of kernel dependencies: the TrueCrypt `tcw` whitening and the BitLocker
//! `elephant` diffusers.
//!
//! Sources: the TrueCrypt on-disk format notes cryptsetup keeps
//! (`TrueCryptOnDiskFormat`, the pre-4.1 "CBC with whitening" mode), and
//! N. Ferguson, "AES-CBC + Elephant diffuser: A Disk Encryption Algorithm
//! for Windows Vista", Microsoft, 2006, §5 (diffusers A and B, rotation
//! constants, cycle counts). Linux's dm-crypt fixes the byte order (32-bit
//! little-endian words) and the order of operations; that is what these
//! follow, so a volume Linux writes opens here.

/// CRC-32 (IEEE, reflected) of `data` from `seed`, with no pre- or
/// post-inversion: Linux `crc32_le(seed, data, len)`, which is what
/// dm-crypt's `crc32(0, ...)` is.
pub(crate) fn crc32_le_raw(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    crc
}

/// Apply (or remove: it is an involution) the TCW whitening of the
/// 512-byte sector `iv_sector` to `data`, from the 16-byte whitening seed
/// at the end of the key.
pub(crate) fn tcw_whiten(whitening: &[u8; 16], iv_sector: u64, data: &mut [u8]) {
    let sector = iv_sector.to_le_bytes();
    let mut buf = [0u8; 16];
    for (index, out) in buf.iter_mut().enumerate() {
        *out = whitening[index] ^ sector[index % 8];
    }
    for word in buf.chunks_exact_mut(4) {
        let crc = crc32_le_raw(0, word);
        word.copy_from_slice(&crc.to_le_bytes());
    }
    for index in 0..4 {
        buf[index] ^= buf[12 + index];
        buf[4 + index] ^= buf[8 + index];
    }
    for chunk in data.chunks_exact_mut(8) {
        for (byte, mask) in chunk.iter_mut().zip(buf.iter()) {
            *byte ^= mask;
        }
    }
    buf.fill(0);
}

#[inline]
fn word(d: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([d[4 * i], d[4 * i + 1], d[4 * i + 2], d[4 * i + 3]])
}

#[inline]
fn set(d: &mut [u8], i: usize, v: u32) {
    d[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
}

/// `d[i1] += d[i2] ^ rotl(d[i3], r)`.
#[inline]
fn add(d: &mut [u8], i1: usize, i2: usize, i3: usize, r: u32) {
    let v = word(d, i1).wrapping_add(word(d, i2) ^ word(d, i3).rotate_left(r));
    set(d, i1, v);
}

/// `d[i1] -= d[i2] ^ rotl(d[i3], r)`.
#[inline]
fn sub(d: &mut [u8], i1: usize, i2: usize, i3: usize, r: u32) {
    let v = word(d, i1).wrapping_sub(word(d, i2) ^ word(d, i3).rotate_left(r));
    set(d, i1, v);
}

/// Diffuser A, decrypt direction (five cycles; rotations 9, 0, 13, 0).
/// `d` is a sector of 32-bit little-endian words, a multiple of four.
pub(crate) fn diffuser_a_decrypt(d: &mut [u8]) {
    let n = d.len() / 4;
    for _ in 0..5 {
        let (mut i1, mut i2, mut i3) = (0, n - 2, n - 5);
        while i1 < n - 1 {
            add(d, i1, i2, i3, 9);
            i1 += 1;
            i2 += 1;
            i3 += 1;
            if i3 >= n {
                i3 -= n;
            }
            add(d, i1, i2, i3, 0);
            i1 += 1;
            i2 += 1;
            i3 += 1;
            if i2 >= n {
                i2 -= n;
            }
            add(d, i1, i2, i3, 13);
            i1 += 1;
            i2 += 1;
            i3 += 1;
            add(d, i1, i2, i3, 0);
            i1 += 1;
            i2 += 1;
            i3 += 1;
        }
    }
}

/// Diffuser A, encrypt direction: the inverse of [`diffuser_a_decrypt`].
pub(crate) fn diffuser_a_encrypt(d: &mut [u8]) {
    let n = d.len() / 4;
    for _ in 0..5 {
        // Indices run down and wrap below zero; keep them in `isize`.
        let (mut i1, mut i2, mut i3) = (n as isize - 1, n as isize - 3, n as isize - 6);
        while i1 > 0 {
            sub(d, i1 as usize, i2 as usize, i3 as usize, 0);
            i1 -= 1;
            i2 -= 1;
            i3 -= 1;
            sub(d, i1 as usize, i2 as usize, i3 as usize, 13);
            i1 -= 1;
            i2 -= 1;
            i3 -= 1;
            if i2 < 0 {
                i2 += n as isize;
            }
            sub(d, i1 as usize, i2 as usize, i3 as usize, 0);
            i1 -= 1;
            i2 -= 1;
            i3 -= 1;
            if i3 < 0 {
                i3 += n as isize;
            }
            sub(d, i1 as usize, i2 as usize, i3 as usize, 9);
            i1 -= 1;
            i2 -= 1;
            i3 -= 1;
        }
    }
}

/// Diffuser B, decrypt direction (three cycles; rotations 0, 10, 0, 25).
pub(crate) fn diffuser_b_decrypt(d: &mut [u8]) {
    let n = d.len() / 4;
    for _ in 0..3 {
        let (mut i1, mut i2, mut i3) = (0, 2, 5);
        while i1 < n - 1 {
            add(d, i1, i2, i3, 0);
            i1 += 1;
            i2 += 1;
            i3 += 1;
            add(d, i1, i2, i3, 10);
            i1 += 1;
            i2 += 1;
            i3 += 1;
            if i2 >= n {
                i2 -= n;
            }
            add(d, i1, i2, i3, 0);
            i1 += 1;
            i2 += 1;
            i3 += 1;
            if i3 >= n {
                i3 -= n;
            }
            add(d, i1, i2, i3, 25);
            i1 += 1;
            i2 += 1;
            i3 += 1;
        }
    }
}

/// Diffuser B, encrypt direction: the inverse of [`diffuser_b_decrypt`].
pub(crate) fn diffuser_b_encrypt(d: &mut [u8]) {
    let n = d.len() / 4;
    for _ in 0..3 {
        let (mut i1, mut i2, mut i3) = (n as isize - 1, 1isize, 4isize);
        while i1 > 0 {
            sub(d, i1 as usize, i2 as usize, i3 as usize, 25);
            i1 -= 1;
            i2 -= 1;
            i3 -= 1;
            if i3 < 0 {
                i3 += n as isize;
            }
            sub(d, i1 as usize, i2 as usize, i3 as usize, 0);
            i1 -= 1;
            i2 -= 1;
            i3 -= 1;
            if i2 < 0 {
                i2 += n as isize;
            }
            sub(d, i1 as usize, i2 as usize, i3 as usize, 10);
            i1 -= 1;
            i2 -= 1;
            i3 -= 1;
            sub(d, i1 as usize, i2 as usize, i3 as usize, 0);
            i1 -= 1;
            i2 -= 1;
            i3 -= 1;
        }
    }
}

/// The Elephant transform of one sector around the CBC layer: `ks` is the
/// 32-byte sector key `E(Kd, e(s)) ‖ E(Kd, e'(s))`. Before encryption
/// (`write`): XOR the sector key into every 32 bytes, then diffusers A and
/// B. After decryption: diffusers B and A inverted, then the XOR.
pub(crate) fn elephant(ks: &[u8; 32], data: &mut [u8], write: bool) {
    if !write {
        diffuser_b_decrypt(data);
        diffuser_a_decrypt(data);
    }
    for chunk in data.chunks_exact_mut(32) {
        for (byte, k) in chunk.iter_mut().zip(ks.iter()) {
            *byte ^= k;
        }
    }
    if write {
        diffuser_a_encrypt(data);
        diffuser_b_encrypt(data);
    }
}
