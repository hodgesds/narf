// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86 debug-register breakpoint encoding (#4101 remainder).
//!
//! `PERF_TYPE_BREAKPOINT` attribute validation landed; the
//! substrate it validates for is DR0–DR3/DR7. This module is the
//! DR7 codec: encode up to four breakpoints (local/global enable,
//! type, length) into the control register, decode it back, and
//! validate a breakpoint the way Linux `arch/x86/kernel/hw_breakpoint.c`
//! does (execution breakpoints are 1 byte, lengths are
//! 1/2/4/8, the address must be aligned to the length). Wiring
//! perf events to per-task DR state and the aarch64 DBGBVR/DBGWVR
//! equivalent remain the #4101 remainder. No hardware claim: this
//! is the register-format half, fixture-tested.

/// Breakpoint trigger type (DR7 R/W field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpType {
    /// Instruction execution (`HW_BREAKPOINT_X`).
    Exec,
    /// Data write (`HW_BREAKPOINT_W`).
    Write,
    /// Data read or write (`HW_BREAKPOINT_RW`).
    ReadWrite,
}

impl BpType {
    fn rw_bits(self) -> u64 {
        match self {
            BpType::Exec => 0b00,
            BpType::Write => 0b01,
            BpType::ReadWrite => 0b11,
        }
    }

    fn from_rw_bits(bits: u64) -> Option<BpType> {
        match bits {
            0b00 => Some(BpType::Exec),
            0b01 => Some(BpType::Write),
            0b11 => Some(BpType::ReadWrite),
            _ => None, // 0b10 is I/O breakpoints (CR4.DE), not perf.
        }
    }
}

/// One hardware breakpoint slot (DR0–DR3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Breakpoint {
    /// Linear address watched.
    pub addr: u64,
    /// Trigger type.
    pub kind: BpType,
    /// Watch length in bytes: 1, 2, 4, or 8.
    pub len: u8,
    /// Global enable (all tasks) vs local (this task).
    pub global: bool,
}

/// Why a breakpoint was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpError {
    /// Length not in {1, 2, 4, 8}.
    BadLen,
    /// Execution breakpoint with length other than 1.
    ExecLen,
    /// Address not aligned to the watch length.
    Misaligned,
    /// More than four breakpoints.
    TooMany,
}

fn len_bits(len: u8) -> Option<u64> {
    match len {
        1 => Some(0b00),
        2 => Some(0b01),
        8 => Some(0b10),
        4 => Some(0b11),
        _ => None,
    }
}

fn bits_len(bits: u64) -> u8 {
    match bits {
        0b00 => 1,
        0b01 => 2,
        0b10 => 8,
        _ => 4,
    }
}

/// Validate one breakpoint.
pub fn validate(bp: &Breakpoint) -> Result<(), BpError> {
    if len_bits(bp.len).is_none() {
        return Err(BpError::BadLen);
    }
    if bp.kind == BpType::Exec && bp.len != 1 {
        return Err(BpError::ExecLen);
    }
    if bp.addr % u64::from(bp.len) != 0 {
        return Err(BpError::Misaligned);
    }
    Ok(())
}

/// Encode breakpoints into a DR7 value. Slots are assigned in
/// order DR0, DR1, DR2, DR3. The reserved bit 10 is set, as the
/// architecture requires.
pub fn encode_dr7(bps: &[Breakpoint]) -> Result<u64, BpError> {
    if bps.len() > 4 {
        return Err(BpError::TooMany);
    }
    let mut dr7: u64 = 1 << 10;
    for (i, bp) in bps.iter().enumerate() {
        validate(bp)?;
        let enable_bit = if bp.global { 2 * i + 1 } else { 2 * i };
        dr7 |= 1u64 << enable_bit;
        let field = 16 + 4 * i;
        dr7 |= bp.kind.rw_bits() << field;
        dr7 |= len_bits(bp.len).expect("validated") << (field + 2);
    }
    Ok(dr7)
}

/// One decoded DR7 slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedSlot {
    /// Local enable (Ln).
    pub local: bool,
    /// Global enable (Gn).
    pub global: bool,
    /// Trigger type, when the R/W field is a perf type.
    pub kind: Option<BpType>,
    /// Watch length in bytes.
    pub len: u8,
}

/// Decode all four DR7 slots.
pub fn decode_dr7(dr7: u64) -> [DecodedSlot; 4] {
    let mut out = [DecodedSlot {
        local: false,
        global: false,
        kind: None,
        len: 1,
    }; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        slot.local = dr7 & (1u64 << (2 * i)) != 0;
        slot.global = dr7 & (1u64 << (2 * i + 1)) != 0;
        let field = 16 + 4 * i;
        slot.kind = BpType::from_rw_bits((dr7 >> field) & 0b11);
        slot.len = bits_len((dr7 >> (field + 2)) & 0b11);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bp(addr: u64, kind: BpType, len: u8, global: bool) -> Breakpoint {
        Breakpoint {
            addr,
            kind,
            len,
            global,
        }
    }

    #[test]
    fn encode_layout() {
        // DR0 local write watch, 4 bytes: L0=1, RW0=01, LEN0=11.
        let dr7 = encode_dr7(&[bp(0x1000, BpType::Write, 4, false)]).expect("valid");
        assert_eq!(dr7 & 1, 1);
        assert_eq!((dr7 >> 16) & 0b11, 0b01);
        assert_eq!((dr7 >> 18) & 0b11, 0b11);
        assert_eq!(dr7 & (1 << 10), 1 << 10, "reserved bit set");
        // DR1 global exec: G1 is bit 3.
        let dr7 = encode_dr7(&[
            bp(0x1000, BpType::Write, 4, false),
            bp(0x2000, BpType::Exec, 1, true),
        ])
        .expect("valid");
        assert_eq!(dr7 & (1 << 3), 1 << 3);
    }

    #[test]
    fn decode_round_trip() {
        let dr7 = encode_dr7(&[
            bp(0x1000, BpType::ReadWrite, 8, false),
            bp(0x2000, BpType::Exec, 1, true),
        ])
        .expect("valid");
        let slots = decode_dr7(dr7);
        assert!(slots[0].local && !slots[0].global);
        assert_eq!(slots[0].kind, Some(BpType::ReadWrite));
        assert_eq!(slots[0].len, 8);
        assert!(slots[1].global);
        assert_eq!(slots[1].kind, Some(BpType::Exec));
        assert!(!slots[2].local && !slots[2].global);
    }

    #[test]
    fn validation_refusals() {
        assert_eq!(
            validate(&bp(0x1000, BpType::Write, 3, false)),
            Err(BpError::BadLen)
        );
        assert_eq!(
            validate(&bp(0x1000, BpType::Exec, 4, false)),
            Err(BpError::ExecLen)
        );
        assert_eq!(
            validate(&bp(0x1002, BpType::Write, 4, false)),
            Err(BpError::Misaligned)
        );
        let five = [bp(0x1000, BpType::Exec, 1, false); 5];
        assert_eq!(encode_dr7(&five), Err(BpError::TooMany));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_dr7_codec() -> TestResult {
        let bp = Breakpoint {
            addr: 0x1000,
            kind: BpType::Write,
            len: 4,
            global: false,
        };
        match encode_dr7(&[bp]) {
            Ok(dr7) if decode_dr7(dr7)[0].len == 4 => TestResult::Pass,
            _ => TestResult::Fail("DR7 encode/decode wrong"),
        }
    }
    kernel_test_in!("arch/dr7", smoke_dr7_codec);
}
