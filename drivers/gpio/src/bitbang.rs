// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GPIO bitbang SPI + I2C masters (#3755 remainder 7:
//! `spi-gpio` / `i2c-gpio` in Linux). Pure transfer planners
//! over an abstract pin sink: the caller drives real GPIO
//! lines, this module owns mode/phase, bit order, open-drain
//! emulation and clock-stretch admission, fixture-tested
//! without hardware.

/// One pin operation, in emission order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PinOp {
    SetSck(bool),
    SetMosi(bool),
    SetSda(bool),
    SetScl(bool),
    /// Sample MISO (SPI) / SDA (I2C) into the next bit slot.
    Sample,
    /// Half-clock delay tick (caller maps to its delay).
    Delay,
}

/// SPI mode (CPOL/CPHA) as in Linux `SPI_CPOL`/`SPI_CPHA`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SpiMode {
    pub cpol: bool,
    pub cpha: bool,
    pub lsb_first: bool,
}

/// Plan one SPI byte transfer: 8 clocks, MOSI set on the
/// inactive edge, MISO sampled on the active edge (CPHA=0)
/// or the trailing edge (CPHA=1), per Linux `spi-gpio`
/// bitbang timing. Returns the op count written.
pub fn spi_byte_plan(mode: SpiMode, byte: u8, out: &mut [PinOp]) -> Option<usize> {
    let mut n = 0;
    let mut push = |op: PinOp, out: &mut [PinOp]| -> Option<()> {
        *out.get_mut(n)? = op;
        n += 1;
        Some(())
    };
    for i in 0..8 {
        let bit = if mode.lsb_first {
            byte >> i & 1 == 1
        } else {
            byte >> (7 - i) & 1 == 1
        };
        if !mode.cpha {
            push(PinOp::SetMosi(bit), out)?;
            push(PinOp::Delay, out)?;
            push(PinOp::SetSck(!mode.cpol), out)?;
            push(PinOp::Sample, out)?;
            push(PinOp::Delay, out)?;
            push(PinOp::SetSck(mode.cpol), out)?;
        } else {
            push(PinOp::SetSck(!mode.cpol), out)?;
            push(PinOp::SetMosi(bit), out)?;
            push(PinOp::Delay, out)?;
            push(PinOp::SetSck(mode.cpol), out)?;
            push(PinOp::Sample, out)?;
            push(PinOp::Delay, out)?;
        }
    }
    Some(n)
}

/// Assemble sampled bits (in sample order) into a byte.
pub fn spi_assemble(mode: SpiMode, bits: &[bool; 8]) -> u8 {
    let mut v = 0u8;
    for (i, b) in bits.iter().enumerate() {
        if *b {
            v |= if mode.lsb_first { 1 << i } else { 1 << (7 - i) };
        }
    }
    v
}

/// I2C bitbang state (Linux `i2c-gpio`): open-drain SDA/SCL
/// with clock-stretch wait bounded by `stretch_limit` polls.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct I2cBitbang {
    pub stretch_limit: u32,
}

impl I2cBitbang {
    /// START condition op sequence.
    pub fn start_plan(&self, out: &mut [PinOp]) -> Option<usize> {
        let ops = [
            PinOp::SetSda(true),
            PinOp::SetScl(true),
            PinOp::Delay,
            PinOp::SetSda(false),
            PinOp::Delay,
            PinOp::SetScl(false),
        ];
        out.get_mut(..ops.len())?.copy_from_slice(&ops);
        Some(ops.len())
    }

    /// STOP condition op sequence.
    pub fn stop_plan(&self, out: &mut [PinOp]) -> Option<usize> {
        let ops = [
            PinOp::SetSda(false),
            PinOp::Delay,
            PinOp::SetScl(true),
            PinOp::Delay,
            PinOp::SetSda(true),
        ];
        out.get_mut(..ops.len())?.copy_from_slice(&ops);
        Some(ops.len())
    }

    /// One byte write + ACK sample plan (9 clocks).
    pub fn write_byte_plan(&self, byte: u8, out: &mut [PinOp]) -> Option<usize> {
        let mut n = 0;
        for i in 0..8 {
            let bit = byte >> (7 - i) & 1 == 1;
            for op in [
                PinOp::SetSda(bit),
                PinOp::Delay,
                PinOp::SetScl(true),
                PinOp::Delay,
                PinOp::SetScl(false),
            ] {
                *out.get_mut(n)? = op;
                n += 1;
            }
        }
        // ACK clock: release SDA, sample.
        for op in [
            PinOp::SetSda(true),
            PinOp::Delay,
            PinOp::SetScl(true),
            PinOp::Sample,
            PinOp::Delay,
            PinOp::SetScl(false),
        ] {
            *out.get_mut(n)? = op;
            n += 1;
        }
        Some(n)
    }

    /// Clock-stretch admission: SCL released but held low by
    /// the slave; give up after `stretch_limit` polls
    /// (Linux `i2c-gpio` timeout -> -ETIMEDOUT).
    pub fn stretch_ok(&self, polls_held: u32) -> bool {
        polls_held <= self.stretch_limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spi_modes_plan_and_assemble() {
        let mut buf = [PinOp::Delay; 64];
        for cpol in [false, true] {
            for cpha in [false, true] {
                let mode = SpiMode {
                    cpol,
                    cpha,
                    lsb_first: false,
                };
                let n = spi_byte_plan(mode, 0xa5, &mut buf).unwrap();
                assert_eq!(n, 48);
                assert_eq!(buf[..n].iter().filter(|o| **o == PinOp::Sample).count(), 8);
            }
        }
        let mode = SpiMode {
            cpol: false,
            cpha: false,
            lsb_first: true,
        };
        assert_eq!(
            spi_assemble(mode, &[true, false, true, false, false, true, false, true]),
            0xa5
        );
        assert!(spi_byte_plan(mode, 0, &mut buf[..4]).is_none());
    }

    #[test]
    fn i2c_plans() {
        let bb = I2cBitbang { stretch_limit: 100 };
        let mut buf = [PinOp::Delay; 64];
        assert_eq!(bb.start_plan(&mut buf), Some(6));
        assert_eq!(bb.stop_plan(&mut buf), Some(5));
        let n = bb.write_byte_plan(0x48 << 1, &mut buf).unwrap();
        assert_eq!(n, 46);
        assert!(bb.stretch_ok(100));
        assert!(!bb.stretch_ok(101));
    }
}
