// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/arm64/chacha.h,
// lib/crypto/arm64/chacha-neon-core.S (the dispatch and the
// `chacha20-neon` / `xchacha*-neon` driver names; this file is written
// from RFC 8439).
// Linux kernel credits: see LICENSES.md.

//! ChaCha20 / ChaCha12 (RFC 8439 §2.3; Bernstein, "ChaCha, a variant of
//! Salsa20") on NEON, four blocks at a time.
//!
//! Register `v{i}` holds state word `i` of four consecutive blocks (lane
//! `k` = block counter `+ k`, a 32-bit wrapping add as RFC 8439 and Linux
//! use), so each quarter-round step is one instruction over four blocks
//! and the column and diagonal rounds differ only in which registers
//! they name. Rotations: 16 is `REV32` on halfwords, 8 a `TBL` byte
//! shuffle, 12 and 7 `SHL` + `SRI`. After the rounds the input words are
//! added back and each group of four registers is transposed (`TRN1`/
//! `TRN2`) into block order.
//!
//! The sequence was checked against the RFC 8439 block function with an
//! interpreter of the emitted instructions; the `crypto/arm64` kernel
//! tests compare it with `crate::chacha20`.

use zeroize::Zeroize;

/// `[0, 1, 2, 3]` (the lane counter offsets), then the rotate-by-8
/// shuffle.
#[repr(C, align(16))]
struct Consts([u32; 4], [u8; 16]);

static CONSTS: Consts = Consts(
    [0, 1, 2, 3],
    [3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14],
);

/// "expand 32-byte k".
pub(crate) const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// The RFC 8439 state for `key`, a 96-bit `nonce` and block `counter`.
pub(crate) fn ietf_state(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u32; 16] {
    let mut st = [0u32; 16];
    st[..4].copy_from_slice(&SIGMA);
    for (w, c) in st[4..12].iter_mut().zip(key.chunks_exact(4)) {
        *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    st[12] = counter;
    for (w, c) in st[13..].iter_mut().zip(nonce.chunks_exact(4)) {
        *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    st
}

/// XOR whole 256-byte chunks with the keystream; `st[12]` advances by
/// four per chunk.
fn chunks(st: &mut [u32; 16], rounds: u32, data: &mut [u8]) {
    let n = data.len() / 256;
    if n == 0 {
        return;
    }
    // SAFETY: plain NEON; `st` is 64 bytes (read, and word 12 written),
    // `CONSTS` 32, `data` holds `n` chunks.
    unsafe {
        neon_asm!(
            "ld1 {{v28.4s, v29.4s}}, [{k}]",
            "2:",
            "ld4r {{v0.4s, v1.4s, v2.4s, v3.4s}}, [{st}]",
            "add {s2}, {st}, #16",
            "ld4r {{v4.4s, v5.4s, v6.4s, v7.4s}}, [{s2}]",
            "add {s2}, {st}, #32",
            "ld4r {{v8.4s, v9.4s, v10.4s, v11.4s}}, [{s2}]",
            "add {s2}, {st}, #48",
            "ld4r {{v12.4s, v13.4s, v14.4s, v15.4s}}, [{s2}]",
            "add v12.4s, v12.4s, v28.4s",
            "mov {r}, {dr}",
            "3:",
            "add v0.4s, v0.4s, v4.4s",
            "add v1.4s, v1.4s, v5.4s",
            "add v2.4s, v2.4s, v6.4s",
            "add v3.4s, v3.4s, v7.4s",
            "eor v12.16b, v12.16b, v0.16b",
            "eor v13.16b, v13.16b, v1.16b",
            "eor v14.16b, v14.16b, v2.16b",
            "eor v15.16b, v15.16b, v3.16b",
            "rev32 v12.8h, v12.8h",
            "rev32 v13.8h, v13.8h",
            "rev32 v14.8h, v14.8h",
            "rev32 v15.8h, v15.8h",
            "add v8.4s, v8.4s, v12.4s",
            "add v9.4s, v9.4s, v13.4s",
            "add v10.4s, v10.4s, v14.4s",
            "add v11.4s, v11.4s, v15.4s",
            "eor v4.16b, v4.16b, v8.16b",
            "eor v5.16b, v5.16b, v9.16b",
            "eor v6.16b, v6.16b, v10.16b",
            "eor v7.16b, v7.16b, v11.16b",
            "shl v16.4s, v4.4s, #12",
            "shl v17.4s, v5.4s, #12",
            "shl v18.4s, v6.4s, #12",
            "shl v19.4s, v7.4s, #12",
            "sri v16.4s, v4.4s, #20",
            "sri v17.4s, v5.4s, #20",
            "sri v18.4s, v6.4s, #20",
            "sri v19.4s, v7.4s, #20",
            "add v0.4s, v0.4s, v16.4s",
            "add v1.4s, v1.4s, v17.4s",
            "add v2.4s, v2.4s, v18.4s",
            "add v3.4s, v3.4s, v19.4s",
            "eor v12.16b, v12.16b, v0.16b",
            "eor v13.16b, v13.16b, v1.16b",
            "eor v14.16b, v14.16b, v2.16b",
            "eor v15.16b, v15.16b, v3.16b",
            "tbl v12.16b, {{v12.16b}}, v29.16b",
            "tbl v13.16b, {{v13.16b}}, v29.16b",
            "tbl v14.16b, {{v14.16b}}, v29.16b",
            "tbl v15.16b, {{v15.16b}}, v29.16b",
            "add v8.4s, v8.4s, v12.4s",
            "add v9.4s, v9.4s, v13.4s",
            "add v10.4s, v10.4s, v14.4s",
            "add v11.4s, v11.4s, v15.4s",
            "eor v16.16b, v16.16b, v8.16b",
            "eor v17.16b, v17.16b, v9.16b",
            "eor v18.16b, v18.16b, v10.16b",
            "eor v19.16b, v19.16b, v11.16b",
            "shl v4.4s, v16.4s, #7",
            "shl v5.4s, v17.4s, #7",
            "shl v6.4s, v18.4s, #7",
            "shl v7.4s, v19.4s, #7",
            "sri v4.4s, v16.4s, #25",
            "sri v5.4s, v17.4s, #25",
            "sri v6.4s, v18.4s, #25",
            "sri v7.4s, v19.4s, #25",
            "add v0.4s, v0.4s, v5.4s",
            "add v1.4s, v1.4s, v6.4s",
            "add v2.4s, v2.4s, v7.4s",
            "add v3.4s, v3.4s, v4.4s",
            "eor v15.16b, v15.16b, v0.16b",
            "eor v12.16b, v12.16b, v1.16b",
            "eor v13.16b, v13.16b, v2.16b",
            "eor v14.16b, v14.16b, v3.16b",
            "rev32 v15.8h, v15.8h",
            "rev32 v12.8h, v12.8h",
            "rev32 v13.8h, v13.8h",
            "rev32 v14.8h, v14.8h",
            "add v10.4s, v10.4s, v15.4s",
            "add v11.4s, v11.4s, v12.4s",
            "add v8.4s, v8.4s, v13.4s",
            "add v9.4s, v9.4s, v14.4s",
            "eor v5.16b, v5.16b, v10.16b",
            "eor v6.16b, v6.16b, v11.16b",
            "eor v7.16b, v7.16b, v8.16b",
            "eor v4.16b, v4.16b, v9.16b",
            "shl v16.4s, v5.4s, #12",
            "shl v17.4s, v6.4s, #12",
            "shl v18.4s, v7.4s, #12",
            "shl v19.4s, v4.4s, #12",
            "sri v16.4s, v5.4s, #20",
            "sri v17.4s, v6.4s, #20",
            "sri v18.4s, v7.4s, #20",
            "sri v19.4s, v4.4s, #20",
            "add v0.4s, v0.4s, v16.4s",
            "add v1.4s, v1.4s, v17.4s",
            "add v2.4s, v2.4s, v18.4s",
            "add v3.4s, v3.4s, v19.4s",
            "eor v15.16b, v15.16b, v0.16b",
            "eor v12.16b, v12.16b, v1.16b",
            "eor v13.16b, v13.16b, v2.16b",
            "eor v14.16b, v14.16b, v3.16b",
            "tbl v15.16b, {{v15.16b}}, v29.16b",
            "tbl v12.16b, {{v12.16b}}, v29.16b",
            "tbl v13.16b, {{v13.16b}}, v29.16b",
            "tbl v14.16b, {{v14.16b}}, v29.16b",
            "add v10.4s, v10.4s, v15.4s",
            "add v11.4s, v11.4s, v12.4s",
            "add v8.4s, v8.4s, v13.4s",
            "add v9.4s, v9.4s, v14.4s",
            "eor v16.16b, v16.16b, v10.16b",
            "eor v17.16b, v17.16b, v11.16b",
            "eor v18.16b, v18.16b, v8.16b",
            "eor v19.16b, v19.16b, v9.16b",
            "shl v5.4s, v16.4s, #7",
            "shl v6.4s, v17.4s, #7",
            "shl v7.4s, v18.4s, #7",
            "shl v4.4s, v19.4s, #7",
            "sri v5.4s, v16.4s, #25",
            "sri v6.4s, v17.4s, #25",
            "sri v7.4s, v18.4s, #25",
            "sri v4.4s, v19.4s, #25",
            "subs {r}, {r}, #1",
            "b.ne 3b",
            "mov {s2}, {st}",
            "ld4r {{v16.4s, v17.4s, v18.4s, v19.4s}}, [{s2}]",
            "add v0.4s, v0.4s, v16.4s",
            "add v1.4s, v1.4s, v17.4s",
            "add v2.4s, v2.4s, v18.4s",
            "add v3.4s, v3.4s, v19.4s",
            "add {s2}, {st}, #16",
            "ld4r {{v16.4s, v17.4s, v18.4s, v19.4s}}, [{s2}]",
            "add v4.4s, v4.4s, v16.4s",
            "add v5.4s, v5.4s, v17.4s",
            "add v6.4s, v6.4s, v18.4s",
            "add v7.4s, v7.4s, v19.4s",
            "add {s2}, {st}, #32",
            "ld4r {{v16.4s, v17.4s, v18.4s, v19.4s}}, [{s2}]",
            "add v8.4s, v8.4s, v16.4s",
            "add v9.4s, v9.4s, v17.4s",
            "add v10.4s, v10.4s, v18.4s",
            "add v11.4s, v11.4s, v19.4s",
            "add {s2}, {st}, #48",
            "ld4r {{v16.4s, v17.4s, v18.4s, v19.4s}}, [{s2}]",
            "add v16.4s, v16.4s, v28.4s",
            "add v12.4s, v12.4s, v16.4s",
            "add v13.4s, v13.4s, v17.4s",
            "add v14.4s, v14.4s, v18.4s",
            "add v15.4s, v15.4s, v19.4s",
            "trn1 v16.4s, v0.4s, v1.4s",
            "trn2 v17.4s, v0.4s, v1.4s",
            "trn1 v18.4s, v2.4s, v3.4s",
            "trn2 v19.4s, v2.4s, v3.4s",
            "trn1 v0.2d, v16.2d, v18.2d",
            "trn1 v1.2d, v17.2d, v19.2d",
            "trn2 v2.2d, v16.2d, v18.2d",
            "trn2 v3.2d, v17.2d, v19.2d",
            "trn1 v16.4s, v4.4s, v5.4s",
            "trn2 v17.4s, v4.4s, v5.4s",
            "trn1 v18.4s, v6.4s, v7.4s",
            "trn2 v19.4s, v6.4s, v7.4s",
            "trn1 v4.2d, v16.2d, v18.2d",
            "trn1 v5.2d, v17.2d, v19.2d",
            "trn2 v6.2d, v16.2d, v18.2d",
            "trn2 v7.2d, v17.2d, v19.2d",
            "trn1 v16.4s, v8.4s, v9.4s",
            "trn2 v17.4s, v8.4s, v9.4s",
            "trn1 v18.4s, v10.4s, v11.4s",
            "trn2 v19.4s, v10.4s, v11.4s",
            "trn1 v8.2d, v16.2d, v18.2d",
            "trn1 v9.2d, v17.2d, v19.2d",
            "trn2 v10.2d, v16.2d, v18.2d",
            "trn2 v11.2d, v17.2d, v19.2d",
            "trn1 v16.4s, v12.4s, v13.4s",
            "trn2 v17.4s, v12.4s, v13.4s",
            "trn1 v18.4s, v14.4s, v15.4s",
            "trn2 v19.4s, v14.4s, v15.4s",
            "trn1 v12.2d, v16.2d, v18.2d",
            "trn1 v13.2d, v17.2d, v19.2d",
            "trn2 v14.2d, v16.2d, v18.2d",
            "trn2 v15.2d, v17.2d, v19.2d",
            "ld1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{p}]",
            "eor v20.16b, v20.16b, v0.16b",
            "eor v21.16b, v21.16b, v4.16b",
            "eor v22.16b, v22.16b, v8.16b",
            "eor v23.16b, v23.16b, v12.16b",
            "st1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{p}], #64",
            "ld1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{p}]",
            "eor v20.16b, v20.16b, v1.16b",
            "eor v21.16b, v21.16b, v5.16b",
            "eor v22.16b, v22.16b, v9.16b",
            "eor v23.16b, v23.16b, v13.16b",
            "st1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{p}], #64",
            "ld1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{p}]",
            "eor v20.16b, v20.16b, v2.16b",
            "eor v21.16b, v21.16b, v6.16b",
            "eor v22.16b, v22.16b, v10.16b",
            "eor v23.16b, v23.16b, v14.16b",
            "st1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{p}], #64",
            "ld1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{p}]",
            "eor v20.16b, v20.16b, v3.16b",
            "eor v21.16b, v21.16b, v7.16b",
            "eor v22.16b, v22.16b, v11.16b",
            "eor v23.16b, v23.16b, v15.16b",
            "st1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{p}], #64",
            "ldr {c:w}, [{st}, #48]",
            "add {c:w}, {c:w}, #4",
            "str {c:w}, [{st}, #48]",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            st = in(reg) st.as_mut_ptr(),
            k = in(reg) &CONSTS as *const Consts,
            dr = in(reg) u64::from(rounds / 2),
            p = inout(reg) data.as_mut_ptr() => _,
            n = inout(reg) n => _,
            s2 = out(reg) _,
            r = out(reg) _,
            c = out(reg) _,
        );
    }
}

/// XOR `data` with the ChaCha keystream of `rounds` (20 or 12) rounds
/// from state `st`; afterwards `st[12]` is the next unused block.
pub(crate) fn xor_stream(st: &mut [u32; 16], rounds: u32, data: &mut [u8]) {
    let start = st[12];
    let whole = data.len() & !255;
    let (head, tail) = data.split_at_mut(whole);
    chunks(st, rounds, head);
    if !tail.is_empty() {
        let mut buf = [0u8; 256];
        buf[..tail.len()].copy_from_slice(tail);
        chunks(st, rounds, &mut buf);
        tail.copy_from_slice(&buf[..tail.len()]);
        buf.zeroize();
    }
    st[12] = start.wrapping_add(data.len().div_ceil(64) as u32);
}
