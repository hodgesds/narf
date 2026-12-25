// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges

//! The opcode and the length of an x86-64 instruction in a byte slice, for the
//! readers of code that the kernel did not produce: no allocation, no panic,
//! and nothing beyond the slice is assumed.
//!
//! Spec: the AMD64 Architecture Programmer's Manual, volume 3, §1 and appendix
//! A. 64-bit mode only; the APX prefixes (REX2 and EVEX map 4) have no length
//! here.

/// The opcode map of an instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Map {
    /// One byte.
    Primary,
    /// `0f xx`.
    Secondary,
    /// `0f 38 xx`, and the vector maps without immediates.
    ThirdPlain,
    /// `0f 3a xx`, and the vector maps with an 8-bit immediate.
    ThirdImmediate8,
    /// XOP map 10, with a 32-bit immediate.
    XopImmediate32,
    /// A map that is not known here.
    Unknown,
}

/// What follows the opcode: whether a ModRM byte does, and how many bytes of
/// immediates.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Operands {
    modrm: bool,
    immediate: usize,
}

/// The instruction at the start of a slice.
#[derive(Copy, Clone, Debug)]
pub struct Instruction<'a> {
    code: &'a [u8],
    /// Where the opcode ends.
    body: usize,
    map: Map,
    opcode: u8,
    vector: bool,
    /// The operand-size prefix.
    operand16: bool,
    /// The address-size prefix.
    address32: bool,
    /// REX.W.
    wide: bool,
}

impl<'a> Instruction<'a> {
    /// The instruction that `code` starts with, or `None` if it ends before the
    /// opcode does.
    pub fn new(code: &'a [u8]) -> Option<Self> {
        let mut at = 0;
        let mut operand16 = false;
        let mut address32 = false;
        let mut first = *code.first()?;
        while matches!(
            first,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3
        ) {
            operand16 |= first == 0x66;
            address32 |= first == 0x67;
            at += 1;
            first = *code.get(at)?;
        }
        let mut wide = false;
        if matches!(first, 0x40..=0x4f) {
            wide = first & 8 != 0;
            at += 1;
            first = *code.get(at)?;
        }
        let instruction = |map, opcode, body, vector| Self {
            code,
            body,
            map,
            opcode,
            vector,
            operand16,
            address32,
            wide,
        };
        // A prefix of `len` bytes that names the map, then the opcode.
        let vector = |len: usize, map| {
            let opcode = *code.get(at + len)?;
            Some(instruction(map, opcode, at + len + 1, true))
        };
        match first {
            0x0f => {
                let second = *code.get(at + 1)?;
                let map = match second {
                    0x38 => Map::ThirdPlain,
                    0x3a => Map::ThirdImmediate8,
                    _ => return Some(instruction(Map::Secondary, second, at + 2, false)),
                };
                let third = *code.get(at + 2)?;
                Some(instruction(map, third, at + 3, false))
            }
            // VEX of two and of three bytes, EVEX
            0xc5 => vector(2, Map::Secondary),
            0xc4 => vector(3, vector_map(*code.get(at + 1)? & 0x1f)),
            0x62 => vector(4, vector_map(*code.get(at + 1)? & 7)),
            // XOP, which POP has the byte of
            0x8f if *code.get(at + 1)? & 0x1f >= 8 => {
                let map = match code[at + 1] & 0x1f {
                    8 => Map::ThirdImmediate8,
                    9 => Map::ThirdPlain,
                    10 => Map::XopImmediate32,
                    _ => Map::Unknown,
                };
                vector(3, map)
            }
            _ => Some(instruction(Map::Primary, first, at + 1, false)),
        }
    }

    /// The opcode's bytes: the primary one and 0, or `0f` and the one after it.
    pub fn opcode(&self) -> [u8; 2] {
        match self.map {
            Map::Primary => [self.opcode, 0],
            Map::ThirdPlain => [0x0f, 0x38],
            Map::ThirdImmediate8 => [0x0f, 0x3a],
            Map::Secondary | Map::XopImmediate32 | Map::Unknown => [0x0f, self.opcode],
        }
    }

    /// Whether the opcode is of a VEX, EVEX or XOP encoding.
    pub fn is_vector(&self) -> bool {
        self.vector
    }

    /// The byte after the opcode, which is the ModRM byte where the opcode has
    /// one.
    pub fn modrm(&self) -> Option<u8> {
        self.code.get(self.body).copied()
    }

    /// The 32 bits after the opcode, which are the displacement of a near call
    /// or jump.
    pub fn relative(&self) -> Option<i32> {
        let bytes = self.code.get(self.body..self.body + 4)?;
        Some(i32::from_le_bytes(bytes.try_into().ok()?))
    }

    /// How many bytes the instruction has, or `None` if it does not end in the
    /// slice or is none.
    pub fn length(&self) -> Option<usize> {
        let operands = self.operands()?;
        let mut len = self.body + operands.immediate;
        if operands.modrm {
            len += self.addressing_len()?;
        }
        (len <= self.code.len()).then_some(len)
    }

    /// The ModRM byte, the SIB byte and the displacement.
    fn addressing_len(&self) -> Option<usize> {
        let modrm = self.modrm()?;
        let (mode, register) = (modrm >> 6, modrm & 7);
        if mode == 3 {
            return Some(1);
        }
        let mut len = 1;
        let mut base = register;
        if register == 4 {
            base = self.code.get(self.body + 1)? & 7;
            len += 1;
        }
        Some(match mode {
            0 if base == 5 => len + 4,
            0 => len,
            1 => len + 1,
            _ => len + 4,
        })
    }

    fn operands(&self) -> Option<Operands> {
        let some = |modrm, immediate| Some(Operands { modrm, immediate });
        match self.map {
            Map::Primary => self.primary_operands(),
            Map::Secondary => match self.opcode {
                0x05..=0x09 | 0x0b | 0x0e | 0x30..=0x37 | 0x77 | 0xa0..=0xa2 | 0xa8..=0xaa => {
                    some(false, 0)
                }
                0xc8..=0xcf => some(false, 0),
                0x80..=0x8f => some(false, 4),
                0x0f | 0x70..=0x73 | 0xa4 | 0xac | 0xba | 0xc2 | 0xc4..=0xc6 => some(true, 1),
                _ => some(true, 0),
            },
            Map::ThirdPlain => some(true, 0),
            Map::ThirdImmediate8 => some(true, 1),
            Map::XopImmediate32 => some(true, 4),
            Map::Unknown => None,
        }
    }

    fn primary_operands(&self) -> Option<Operands> {
        let some = |modrm, immediate| Some(Operands { modrm, immediate });
        // An immediate of the operand size, at most 32 bits.
        let word = if self.operand16 && !self.wide { 2 } else { 4 };
        match self.opcode {
            opcode @ 0x00..=0x3f => match opcode & 7 {
                0..=3 => some(true, 0),
                4 => some(false, 1),
                5 => some(false, word),
                _ => None,
            },
            0x50..=0x5f | 0x6c..=0x6f | 0x90..=0x99 | 0x9b..=0x9f => some(false, 0),
            0x63 | 0x84..=0x8f | 0xd0..=0xd3 | 0xd8..=0xdf | 0xfe | 0xff => some(true, 0),
            0x68 | 0xa9 => some(false, word),
            0x69 | 0x81 | 0xc7 => some(true, word),
            0x6a | 0x70..=0x7f | 0xa8 | 0xb0..=0xb7 | 0xcd | 0xe0..=0xe7 | 0xeb => some(false, 1),
            0x6b | 0x80 | 0x83 | 0xc0 | 0xc1 | 0xc6 => some(true, 1),
            0xa0..=0xa3 => some(false, if self.address32 { 4 } else { 8 }),
            0xa4..=0xa7 | 0xaa..=0xaf | 0xc3 | 0xc9 | 0xcb | 0xcc | 0xcf | 0xd7 => some(false, 0),
            0xb8..=0xbf => some(false, if self.wide { 8 } else { word }),
            0xc2 | 0xca => some(false, 2),
            0xc8 => some(false, 3),
            0xe8 | 0xe9 => some(false, 4),
            0xec..=0xef | 0xf1 | 0xf4 | 0xf5 | 0xf8..=0xfd => some(false, 0),
            // TEST has an immediate, the others of the group have none.
            0xf6 | 0xf7 => {
                let test = self.modrm()? & 0x38 <= 0x08;
                let immediate = if self.opcode == 0xf6 { 1 } else { word };
                some(true, if test { immediate } else { 0 })
            }
            _ => None,
        }
    }
}

/// The map that a VEX or an EVEX prefix names.
fn vector_map(number: u8) -> Map {
    match number {
        1 => Map::Secondary,
        2 | 5 | 6 => Map::ThirdPlain,
        3 => Map::ThirdImmediate8,
        _ => Map::Unknown,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Encodings as an assembler makes them, by their operands.
    fn instruction_lengths() -> TestResult {
        let cases: &[&[u8]] = &[
            &[0x90],
            // cmp %rax,%rbx; cmp $5,%eax; cmp $0x1234,%ax; cmp $1,%eax (long)
            &[0x48, 0x39, 0xc3],
            &[0x83, 0xf8, 0x05],
            &[0x66, 0x3d, 0x34, 0x12],
            &[0x3d, 1, 0, 0, 0],
            // cmpl $0,0x10(%rsp); cmpq $0,0x100(%rip); cmpb $1,(%r12)
            &[0x83, 0x7c, 0x24, 0x10, 0x00],
            &[0x48, 0x83, 0x3d, 0, 1, 0, 0, 0],
            &[0x41, 0x80, 0x3c, 0x24, 0x01],
            // cmpl $0x11223344,0x55667788(,%rax,4)
            &[
                0x81, 0x3c, 0x85, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
            ],
            // test %al,%al; testb $1,8(%rax); testw $1,(%rax); not %eax
            &[0x84, 0xc0],
            &[0xf6, 0x40, 0x08, 0x01],
            &[0x66, 0xf7, 0x00, 0x01, 0x00],
            &[0xf7, 0xd0],
            // movabs $imm,%rax; mov $imm,%eax; mov 0x8 bytes,%al; enter
            &[0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8],
            &[0xb8, 1, 2, 3, 4],
            &[0xa0, 1, 2, 3, 4, 5, 6, 7, 8],
            &[0xc8, 0x10, 0x00, 0x00],
            // pop (%rax); movzbl; syscall; shufps; pshufb; palignr
            &[0x8f, 0x00],
            &[0x0f, 0xb6, 0x07],
            &[0x0f, 0x05],
            &[0x0f, 0xc6, 0xc1, 0x1b],
            &[0x66, 0x0f, 0x38, 0x00, 0xc1],
            &[0x66, 0x0f, 0x3a, 0x0f, 0xc1, 0x08],
            // vzeroupper; vpcmpeqb; vpermq $imm; an EVEX move with disp8
            &[0xc5, 0xf8, 0x77],
            &[0xc5, 0xfd, 0x74, 0x07],
            &[0xc4, 0xe3, 0xfd, 0x00, 0xc0, 0xd8],
            &[0x62, 0xf1, 0x7c, 0x48, 0x10, 0x47, 0x01],
            // jne, long; call; rep movsb
            &[0x0f, 0x85, 1, 0, 0, 0],
            &[0xe8, 1, 0, 0, 0],
            &[0xf3, 0xa4],
        ];
        for code in cases {
            let mut padded = [0xccu8; 32];
            padded[..code.len()].copy_from_slice(code);
            let len = |code: &[u8]| Instruction::new(code).and_then(|insn| insn.length());
            if len(&padded) != Some(code.len()) || len(code) != Some(code.len()) {
                return TestResult::Fail("an instruction has the wrong length");
            }
            if len(&code[..code.len() - 1]).is_some() {
                return TestResult::Fail("a cut instruction has a length");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/insn_len", instruction_lengths);

    /// No byte sequence reaches beyond the slice.
    fn instructions_end_in_the_slice() -> TestResult {
        for first in 0..=255u8 {
            for second in 0..=255u8 {
                let code = [first, second, second, first, 0x44, second, 0, 0];
                for end in 0..=code.len() {
                    let len = Instruction::new(&code[..end]).and_then(|insn| insn.length());
                    if len.is_some_and(|len| len == 0 || len > end) {
                        return TestResult::Fail("a length beyond the slice");
                    }
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/insn_len", instructions_end_in_the_slice);
}
