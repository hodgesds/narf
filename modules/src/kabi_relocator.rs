// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! KABI relocator escape validation (#4018 whole-issue).
//!
//! A `.ko` is restricted at link time to the `narf_*` KSYMTAB
//! surface; the bypasses are ways a signed-but-curious image
//! escapes that gate through the relocator: absolute symbols
//! naming kernel addresses, addends that walk out of the module
//! image, and CRC mismatches waved through. This module is the
//! validation core for each relocation before it is applied.

/// Relocation kind the loader understands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// Absolute 64-bit.
    Abs64,
    /// PC-relative 32-bit.
    Pc32,
    /// Absolute 32-bit (must fit).
    Abs32,
}

/// Symbol binding from the module ELF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    /// Defined in the module image at this offset.
    ModuleDefined(u64),
    /// Undefined: must resolve through KSYMTAB.
    Undefined,
    /// SHN_ABS absolute symbol with this value.
    Absolute(u64),
}

/// One relocation to validate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Relocation {
    /// Kind.
    pub kind: RelocKind,
    /// Symbol it references.
    pub symbol: SymbolKind,
    /// Addend.
    pub addend: i64,
    /// Offset in the module image being patched.
    pub patch_offset: u64,
}

/// Why a relocation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocError {
    /// SHN_ABS symbol: absolute values bypass the export gate.
    AbsoluteSymbol,
    /// Result lands outside the module image.
    EscapesImage,
    /// Result does not fit the field width.
    Overflow,
    /// Patch site outside the module image.
    BadPatchSite,
}

/// Validate a relocation whose symbol resolved to `resolved`
/// (for undefined symbols, the KSYMTAB address; for defined,
/// image base + offset). `image_base`/`image_len` bound the
/// module image; PC-relative results may legitimately point at
/// kernel exports, absolute results into the image must stay in
/// it, and absolute symbols refuse outright.
pub fn validate(
    reloc: &Relocation,
    resolved: u64,
    image_base: u64,
    image_len: u64,
) -> Result<u64, RelocError> {
    if matches!(reloc.symbol, SymbolKind::Absolute(_)) {
        return Err(RelocError::AbsoluteSymbol);
    }
    if reloc.patch_offset >= image_len {
        return Err(RelocError::BadPatchSite);
    }
    let value = (resolved as i128) + i128::from(reloc.addend);
    match reloc.kind {
        RelocKind::Abs64 => {
            if value < 0 || value > i128::from(u64::MAX) {
                return Err(RelocError::Overflow);
            }
            if matches!(reloc.symbol, SymbolKind::ModuleDefined(_)) {
                let v = value as u64;
                if v < image_base || v >= image_base + image_len {
                    return Err(RelocError::EscapesImage);
                }
            }
            Ok(value as u64)
        }
        RelocKind::Abs32 => {
            if !(0..=i128::from(u32::MAX)).contains(&value) {
                return Err(RelocError::Overflow);
            }
            Ok(value as u64)
        }
        RelocKind::Pc32 => {
            let pc = image_base + reloc.patch_offset;
            let disp = value - i128::from(pc);
            if disp < i128::from(i32::MIN) || disp > i128::from(i32::MAX) {
                return Err(RelocError::Overflow);
            }
            Ok(disp as i64 as u64)
        }
    }
}

/// Per-symbol CRC check: a mismatch refuses the load, it is not
/// a warning (Linux `check_version` with `CONFIG_MODVERSIONS`).
pub fn crc_ok(expected: u32, found: u32) -> bool {
    expected == found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reloc(kind: RelocKind, symbol: SymbolKind, addend: i64) -> Relocation {
        Relocation {
            kind,
            symbol,
            addend,
            patch_offset: 0x100,
        }
    }

    #[test]
    fn absolute_symbols_refused() {
        let r = reloc(
            RelocKind::Abs64,
            SymbolKind::Absolute(0xffff_8000_0000_0000),
            0,
        );
        assert_eq!(
            validate(&r, 0xffff_8000_0000_0000, 0x1000_0000, 0x10_0000),
            Err(RelocError::AbsoluteSymbol)
        );
    }

    #[test]
    fn defined_symbol_must_stay_in_image() {
        let r = reloc(RelocKind::Abs64, SymbolKind::ModuleDefined(0x200), 0);
        assert_eq!(
            validate(&r, 0x1000_0200, 0x1000_0000, 0x10_0000),
            Ok(0x1000_0200)
        );
        let escaping = reloc(
            RelocKind::Abs64,
            SymbolKind::ModuleDefined(0x200),
            0x20_0000,
        );
        assert_eq!(
            validate(&escaping, 0x1000_0200, 0x1000_0000, 0x10_0000),
            Err(RelocError::EscapesImage)
        );
    }

    #[test]
    fn width_and_pc_relative() {
        let r = reloc(RelocKind::Abs32, SymbolKind::Undefined, 0);
        assert_eq!(
            validate(&r, 0x1_0000_0000, 0x1000_0000, 0x10_0000),
            Err(RelocError::Overflow)
        );
        let r = reloc(RelocKind::Pc32, SymbolKind::Undefined, -4);
        assert!(validate(&r, 0x1000_1000, 0x1000_0000, 0x10_0000).is_ok());
        assert!(!crc_ok(1, 2));
        assert!(crc_ok(7, 7));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_kabi_relocator() -> TestResult {
        let r = Relocation {
            kind: RelocKind::Abs64,
            symbol: SymbolKind::Absolute(0x1000),
            addend: 0,
            patch_offset: 0,
        };
        if validate(&r, 0x1000, 0x1000_0000, 0x10000) != Err(RelocError::AbsoluteSymbol) {
            return TestResult::Fail("ABS relocation admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("modules/kabi", smoke_kabi_relocator);
}
