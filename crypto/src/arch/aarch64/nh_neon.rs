// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/arm64/nh.h,
// lib/crypto/arm64/nh-neon-core.S, lib/crypto/nh.c (the dispatch and
// the NH definition; this file is written from the Adiantum paper §6.3).
// Linux kernel credits: see LICENSES.md.

//! NH (Adiantum §6.3: four passes, stride two) on NEON.
//!
//! Per 16-byte message unit `m` and pass `p`, NH adds
//! `(m0 + k0)(m2 + k2) + (m1 + k1)(m3 + k3)` with `k = key[4u + 4p..]`.
//! One `ADD .4S` forms `m + k` for a pass; `EXT #8` lines lanes 2, 3 up
//! under lanes 0, 1, and one `UMLAL .2D` accumulates both products into
//! two 64-bit lanes, summed at the end. The pass keys of unit `u + 1`
//! are those of unit `u` shifted by one vector, so each unit loads one
//! new key vector. No branch or address depends on the data or key.

/// NH over `msg` (whole 16-byte units, any count) with `key`, which
/// must hold at least `msg.len() / 4 + 12` words; `None` otherwise.
pub(crate) fn nh(key: &[u32], msg: &[u8]) -> Option<[u64; 4]> {
    let units = msg.len() / 16;
    if msg.len() % 16 != 0 || key.len() < 4 * units + 12 {
        return None;
    }
    let mut out = [0u64; 4];
    if units == 0 {
        return Some(out);
    }
    // SAFETY: plain NEON; reads `16·units` bytes of `msg` and
    // `4·units + 12` words of `key` (both checked above) and writes the
    // 32-byte `out`; every vector register written is declared.
    unsafe {
        neon_asm!(
            "movi v16.2d, #0",
            "movi v17.2d, #0",
            "movi v18.2d, #0",
            "movi v19.2d, #0",
            "ld1 {{v0.4s, v1.4s, v2.4s}}, [{k}], #48",
            "2:",
            "ld1 {{v3.4s}}, [{k}], #16",
            "ld1 {{v4.4s}}, [{m}], #16",
            "add v5.4s, v4.4s, v0.4s",
            "add v6.4s, v4.4s, v1.4s",
            "add v7.4s, v4.4s, v2.4s",
            "add v20.4s, v4.4s, v3.4s",
            "ext v21.16b, v5.16b, v5.16b, #8",
            "ext v22.16b, v6.16b, v6.16b, #8",
            "ext v23.16b, v7.16b, v7.16b, #8",
            "ext v24.16b, v20.16b, v20.16b, #8",
            "umlal v16.2d, v5.2s, v21.2s",
            "umlal v17.2d, v6.2s, v22.2s",
            "umlal v18.2d, v7.2s, v23.2s",
            "umlal v19.2d, v20.2s, v24.2s",
            "mov v0.16b, v1.16b",
            "mov v1.16b, v2.16b",
            "mov v2.16b, v3.16b",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "addp v16.2d, v16.2d, v17.2d",
            "addp v18.2d, v18.2d, v19.2d",
            "st1 {{v16.2d}}, [{o}], #16",
            "st1 {{v18.2d}}, [{o}]",
            k = inout(reg) key.as_ptr() => _,
            m = inout(reg) msg.as_ptr() => _,
            n = inout(reg) units => _,
            o = inout(reg) out.as_mut_ptr() => _,
        );
    }
    Some(out)
}
