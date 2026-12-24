// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/arm64/sha3-ce-core.S (one
// state at a time with the same FEAT_SHA3 instructions; not consulted).
// Linux kernel credits: see LICENSES.md.

//! KECCAK-p[1600, 24] on two states at once, one state per 64-bit half
//! of a 128-bit register (FIPS 202 §3.3), run twice for the four states
//! of a [`crate::sha3x4::State4`].
//!
//! Written from FIPS 202 §3.2 and the Arm ARM instruction descriptions.
//! Lane `i` (indexed `x + 5y`) of the pair lives in `v{i}` for all 24
//! rounds; `v25`–`v31` are scratch. Per round:
//!
//! - θ: column parities `C[x]` in `v25`–`v29`. Plain NEON computes each
//!   `D[x] = C[x−1] ⊕ rot(C[x+1], 1)` into `v30` / `v31` and applies it
//!   to its column at once, in an order that frees each `C` after its
//!   last use. With FEAT_SHA3, `EOR3` forms the parities and `RAX1` the
//!   five `D`s, which stay live for the next step.
//! - ρ and π: π is one 24-cycle on lanes 1–24 (lane 0 is fixed and
//!   unrotated), so the lanes move in place by walking the cycle
//!   backwards from lane 1, which is first copied aside. A rotation is
//!   `SHL` + `SRI` (shift right and insert); FEAT_SHA3's `XAR` folds
//!   the θ xor and the rotation into one instruction.
//! - χ per row: `BIC` + `EOR`, or one `BCAX` per lane.
//! - ι: `LD1R` broadcasts the round constant.
//!
//! NEON needs no section on aarch64 (see [`crate::arch`]). The kernel
//! tests compare both variants against
//! [`crate::sha3::keccak_f1600_portable`], and [`crate::sha3x4`] checks
//! each once on the running CPU before selecting it.

use crate::sha3::{RC as RC_TABLE, ROUNDS};
use crate::sha3x4::State4;
use core::sync::atomic::{AtomicU8, Ordering};

/// The ι constants, addressable for `LD1R`.
static RC: [u64; ROUNDS] = RC_TABLE;

/// FEAT_SHA3: 0 not yet probed, 1 absent, 2 present.
static SHA3: AtomicU8 = AtomicU8::new(0);

/// Whether this CPU has FEAT_SHA3 (`ID_AA64ISAR0_EL1.SHA3`), probed
/// once: under a hypervisor an ID-register read can trap.
pub(crate) fn has_sha3() -> bool {
    match SHA3.load(Ordering::Relaxed) {
        0 => {
            let on = crate::accel::Features::probe().sha3;
            SHA3.store(1 + u8::from(on), Ordering::Relaxed);
            on
        }
        v => v == 2,
    }
}

/// `$op` (`ldr` / `str`) on the 25 lanes of a pair at stride 32 bytes
/// from `{p}`.
#[rustfmt::skip]
macro_rules! all_lanes {
    ($op:literal) => {
        concat!(
            $op, " q0, [{p}, #0]\n", $op, " q1, [{p}, #32]\n",
            $op, " q2, [{p}, #64]\n", $op, " q3, [{p}, #96]\n",
            $op, " q4, [{p}, #128]\n", $op, " q5, [{p}, #160]\n",
            $op, " q6, [{p}, #192]\n", $op, " q7, [{p}, #224]\n",
            $op, " q8, [{p}, #256]\n", $op, " q9, [{p}, #288]\n",
            $op, " q10, [{p}, #320]\n", $op, " q11, [{p}, #352]\n",
            $op, " q12, [{p}, #384]\n", $op, " q13, [{p}, #416]\n",
            $op, " q14, [{p}, #448]\n", $op, " q15, [{p}, #480]\n",
            $op, " q16, [{p}, #512]\n", $op, " q17, [{p}, #544]\n",
            $op, " q18, [{p}, #576]\n", $op, " q19, [{p}, #608]\n",
            $op, " q20, [{p}, #640]\n", $op, " q21, [{p}, #672]\n",
            $op, " q22, [{p}, #704]\n", $op, " q23, [{p}, #736]\n",
            $op, " q24, [{p}, #768]\n",
        )
    };
}

/// θ, NEON: `v{c}` = the parity of the column in `v{l0}`..`v{l4}`.
#[rustfmt::skip]
macro_rules! neon_c {
    ($c:literal, $l0:literal, $l1:literal, $l2:literal, $l3:literal, $l4:literal) => {
        concat!(
            "eor v", $c, ".16b, v", $l0, ".16b, v", $l1, ".16b\n",
            "eor v", $c, ".16b, v", $c, ".16b, v", $l2, ".16b\n",
            "eor v", $c, ".16b, v", $c, ".16b, v", $l3, ".16b\n",
            "eor v", $c, ".16b, v", $c, ".16b, v", $l4, ".16b\n",
        )
    };
}

/// θ, NEON: `v{d} = v{p} ⊕ rot(v{n}, 1)`, then xor it into the column
/// `v{l0}`..`v{l4}`.
#[rustfmt::skip]
macro_rules! neon_d {
    ($d:literal, $n:literal, $p:literal,
     $l0:literal, $l1:literal, $l2:literal, $l3:literal, $l4:literal) => {
        concat!(
            "shl v", $d, ".2d, v", $n, ".2d, #1\n",
            "sri v", $d, ".2d, v", $n, ".2d, #63\n",
            "eor v", $d, ".16b, v", $d, ".16b, v", $p, ".16b\n",
            "eor v", $l0, ".16b, v", $l0, ".16b, v", $d, ".16b\n",
            "eor v", $l1, ".16b, v", $l1, ".16b, v", $d, ".16b\n",
            "eor v", $l2, ".16b, v", $l2, ".16b, v", $d, ".16b\n",
            "eor v", $l3, ".16b, v", $l3, ".16b, v", $d, ".16b\n",
            "eor v", $l4, ".16b, v", $l4, ".16b, v", $d, ".16b\n",
        )
    };
}

/// ρ π, NEON: `v{dst} = rot(v{src}, l)`, `r = 64 − l`.
#[rustfmt::skip]
macro_rules! neon_rot {
    ($dst:literal, $src:literal, $l:literal, $r:literal) => {
        concat!(
            "shl v", $dst, ".2d, v", $src, ".2d, #", $l, "\n",
            "sri v", $dst, ".2d, v", $src, ".2d, #", $r, "\n",
        )
    };
}

/// χ, NEON, on the row `v{l0}`..`v{l4}`: every `¬B[x+1] ∧ B[x+2]` first
/// (`BIC` is `n ∧ ¬m`), then the xors.
#[rustfmt::skip]
macro_rules! neon_chi {
    ($l0:literal, $l1:literal, $l2:literal, $l3:literal, $l4:literal) => {
        concat!(
            "bic v25.16b, v", $l2, ".16b, v", $l1, ".16b\n",
            "bic v26.16b, v", $l3, ".16b, v", $l2, ".16b\n",
            "bic v27.16b, v", $l4, ".16b, v", $l3, ".16b\n",
            "bic v28.16b, v", $l0, ".16b, v", $l4, ".16b\n",
            "bic v29.16b, v", $l1, ".16b, v", $l0, ".16b\n",
            "eor v", $l0, ".16b, v", $l0, ".16b, v25.16b\n",
            "eor v", $l1, ".16b, v", $l1, ".16b, v26.16b\n",
            "eor v", $l2, ".16b, v", $l2, ".16b, v27.16b\n",
            "eor v", $l3, ".16b, v", $l3, ".16b, v28.16b\n",
            "eor v", $l4, ".16b, v", $l4, ".16b, v29.16b\n",
        )
    };
}

/// One round, plain Advanced SIMD.
#[rustfmt::skip]
macro_rules! neon_round {
    () => {
        concat!(
            neon_c!(25, 0, 5, 10, 15, 20),
            neon_c!(26, 1, 6, 11, 16, 21),
            neon_c!(27, 2, 7, 12, 17, 22),
            neon_c!(28, 3, 8, 13, 18, 23),
            neon_c!(29, 4, 9, 14, 19, 24),
            // D1, D4, D2, D0, D3: after D4 C0 is dead, after D2 C3, ...
            neon_d!(30, 27, 25, 1, 6, 11, 16, 21),
            neon_d!(31, 25, 28, 4, 9, 14, 19, 24),
            neon_d!(30, 28, 26, 2, 7, 12, 17, 22),
            neon_d!(31, 26, 29, 0, 5, 10, 15, 20),
            neon_d!(30, 29, 27, 3, 8, 13, 18, 23),
            // ρ π: lane 1 aside, then each lane from its π-predecessor.
            "mov v25.16b, v1.16b\n",
            neon_rot!(1, 6, 44, 20),
            neon_rot!(6, 9, 20, 44),
            neon_rot!(9, 22, 61, 3),
            neon_rot!(22, 14, 39, 25),
            neon_rot!(14, 20, 18, 46),
            neon_rot!(20, 2, 62, 2),
            neon_rot!(2, 12, 43, 21),
            neon_rot!(12, 13, 25, 39),
            neon_rot!(13, 19, 8, 56),
            neon_rot!(19, 23, 56, 8),
            neon_rot!(23, 15, 41, 23),
            neon_rot!(15, 4, 27, 37),
            neon_rot!(4, 24, 14, 50),
            neon_rot!(24, 21, 2, 62),
            neon_rot!(21, 8, 55, 9),
            neon_rot!(8, 16, 45, 19),
            neon_rot!(16, 5, 36, 28),
            neon_rot!(5, 3, 28, 36),
            neon_rot!(3, 18, 21, 43),
            neon_rot!(18, 17, 15, 49),
            neon_rot!(17, 11, 10, 54),
            neon_rot!(11, 7, 6, 58),
            neon_rot!(7, 10, 3, 61),
            neon_rot!(10, 25, 1, 63),
            neon_chi!(0, 1, 2, 3, 4),
            neon_chi!(5, 6, 7, 8, 9),
            neon_chi!(10, 11, 12, 13, 14),
            neon_chi!(15, 16, 17, 18, 19),
            neon_chi!(20, 21, 22, 23, 24),
            "ld1r {{v30.2d}}, [{rc}], #8\n",
            "eor v0.16b, v0.16b, v30.16b\n",
        )
    };
}

/// θ, FEAT_SHA3: two `EOR3`s per column parity.
#[rustfmt::skip]
macro_rules! sha3_c {
    ($c:literal, $l0:literal, $l1:literal, $l2:literal, $l3:literal, $l4:literal) => {
        concat!(
            "eor3 v", $c, ".16b, v", $l0, ".16b, v", $l1, ".16b, v", $l2, ".16b\n",
            "eor3 v", $c, ".16b, v", $c, ".16b, v", $l3, ".16b, v", $l4, ".16b\n",
        )
    };
}

/// θ-apply, ρ, π, FEAT_SHA3: `v{dst} = ror(v{src} ⊕ v{d}, r)`.
#[rustfmt::skip]
macro_rules! sha3_xar {
    ($dst:literal, $src:literal, $d:literal, $r:literal) => {
        concat!("xar v", $dst, ".2d, v", $src, ".2d, v", $d, ".2d, #", $r, "\n")
    };
}

/// χ, FEAT_SHA3: `BCAX d, n, m, a` is `n ⊕ (m ∧ ¬a)`. `B[0]` and `B[1]`
/// are kept in `v27` / `v29` for the last two lanes.
#[rustfmt::skip]
macro_rules! sha3_chi {
    ($l0:literal, $l1:literal, $l2:literal, $l3:literal, $l4:literal) => {
        concat!(
            "mov v27.16b, v", $l0, ".16b\n",
            "mov v29.16b, v", $l1, ".16b\n",
            "bcax v", $l0, ".16b, v", $l0, ".16b, v", $l2, ".16b, v", $l1, ".16b\n",
            "bcax v", $l1, ".16b, v", $l1, ".16b, v", $l3, ".16b, v", $l2, ".16b\n",
            "bcax v", $l2, ".16b, v", $l2, ".16b, v", $l4, ".16b, v", $l3, ".16b\n",
            "bcax v", $l3, ".16b, v", $l3, ".16b, v27.16b, v", $l4, ".16b\n",
            "bcax v", $l4, ".16b, v", $l4, ".16b, v29.16b, v27.16b\n",
        )
    };
}

/// One round with FEAT_SHA3.
#[rustfmt::skip]
macro_rules! sha3_round {
    () => {
        concat!(
            sha3_c!(25, 0, 5, 10, 15, 20),
            sha3_c!(26, 1, 6, 11, 16, 21),
            sha3_c!(27, 2, 7, 12, 17, 22),
            sha3_c!(28, 3, 8, 13, 18, 23),
            sha3_c!(29, 4, 9, 14, 19, 24),
            // `RAX1 d, n, m` is `n ⊕ rot(m, 1)`. D1 → v30, D4 → v31, then
            // D2, D0, D3 into the parities they no longer need:
            // D0 = v28, D1 = v30, D2 = v25, D3 = v26, D4 = v31.
            "rax1 v30.2d, v25.2d, v27.2d\n",
            "rax1 v31.2d, v28.2d, v25.2d\n",
            "rax1 v25.2d, v26.2d, v28.2d\n",
            "rax1 v28.2d, v29.2d, v26.2d\n",
            "rax1 v26.2d, v27.2d, v29.2d\n",
            "eor v0.16b, v0.16b, v28.16b\n",
            "mov v27.16b, v1.16b\n",
            sha3_xar!(1, 6, 30, 20),
            sha3_xar!(6, 9, 31, 44),
            sha3_xar!(9, 22, 25, 3),
            sha3_xar!(22, 14, 31, 25),
            sha3_xar!(14, 20, 28, 46),
            sha3_xar!(20, 2, 25, 2),
            sha3_xar!(2, 12, 25, 21),
            sha3_xar!(12, 13, 26, 39),
            sha3_xar!(13, 19, 31, 56),
            sha3_xar!(19, 23, 26, 8),
            sha3_xar!(23, 15, 28, 23),
            sha3_xar!(15, 4, 31, 37),
            sha3_xar!(4, 24, 31, 50),
            sha3_xar!(24, 21, 30, 62),
            sha3_xar!(21, 8, 26, 9),
            sha3_xar!(8, 16, 30, 19),
            sha3_xar!(16, 5, 28, 28),
            sha3_xar!(5, 3, 26, 36),
            sha3_xar!(3, 18, 26, 43),
            sha3_xar!(18, 17, 25, 49),
            sha3_xar!(17, 11, 30, 54),
            sha3_xar!(11, 7, 25, 58),
            sha3_xar!(7, 10, 28, 61),
            sha3_xar!(10, 27, 30, 63),
            sha3_chi!(0, 1, 2, 3, 4),
            sha3_chi!(5, 6, 7, 8, 9),
            sha3_chi!(10, 11, 12, 13, 14),
            sha3_chi!(15, 16, 17, 18, 19),
            sha3_chi!(20, 21, 22, 23, 24),
            "ld1r {{v30.2d}}, [{rc}], #8\n",
            "eor v0.16b, v0.16b, v30.16b\n",
        )
    };
}

/// Load the pair at `$p`, run 24 rounds of `$round`, store it back.
macro_rules! permute2 {
    ($p:expr, $($round:tt)*) => {
        // SAFETY: `$p` names a pair of states inside a `State4`: 25 lanes
        // of 16 bytes at stride 32, 16-byte aligned. `{rc}` walks the 24
        // round constants. Every vector register is declared clobbered;
        // `subs` writes the flags.
        unsafe {
            core::arch::asm!(
                all_lanes!("ldr"),
                "2:",
                $($round)*,
                "subs {n}, {n}, #1",
                "b.ne 2b",
                all_lanes!("str"),
                p = in(reg) $p,
                rc = inout(reg) RC.as_ptr() => _,
                n = inout(reg) ROUNDS => _,
                out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                out("v16") _, out("v17") _, out("v18") _, out("v19") _,
                out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                out("v24") _, out("v25") _, out("v26") _, out("v27") _,
                out("v28") _, out("v29") _, out("v30") _, out("v31") _,
                options(nostack),
            );
        }
    };
}

/// KECCAK-p[1600, 24] on the four states, two at a time, with Advanced
/// SIMD (mandatory in ARMv8-A).
pub(crate) fn permute_x4_neon(s: &mut State4) {
    let p = s.0.as_mut_ptr().cast::<u64>();
    permute2!(p, neon_round!());
    // States 2 and 3 are the upper 16 bytes of each 32-byte lane group.
    permute2!(p.wrapping_add(2), neon_round!());
}

/// KECCAK-p[1600, 24] on the four states, two at a time, with FEAT_SHA3.
///
/// # Safety
/// [`has_sha3`] must have returned true.
pub(crate) unsafe fn permute_x4_sha3(s: &mut State4) {
    let p = s.0.as_mut_ptr().cast::<u64>();
    permute2!(p, ".arch_extension sha3\n", sha3_round!());
    permute2!(p.wrapping_add(2), ".arch_extension sha3\n", sha3_round!());
}
