// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DT interrupt decoding (issue #1048).
//!
//! A DT node's `interrupts` property is cells whose meaning
//! the interrupt parent defines; for GIC parents it is
//! type/number/flags. Translating that to a hardware ID with
//! trigger validation is required before any DT device can
//! take an interrupt.

/// GIC interrupt types in the DT specifier.
pub const IRQ_TYPE_SPI: u32 = 0;
pub const IRQ_TYPE_PPI: u32 = 1;
/// Hardware ID bases: SGI 0-15, PPI 16-31, SPI 32+.
pub const PPI_BASE: u32 = 16;
pub const SPI_BASE: u32 = 32;
/// Trigger flags (DT binding): edge/level, polarity.
pub const IRQ_FLAG_EDGE_RISING: u32 = 1;
pub const IRQ_FLAG_EDGE_FALLING: u32 = 2;
pub const IRQ_FLAG_LEVEL_HIGH: u32 = 4;
pub const IRQ_FLAG_LEVEL_LOW: u32 = 8;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Trigger {
    EdgeRising,
    EdgeFalling,
    EdgeBoth,
    LevelHigh,
    LevelLow,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DecodedInterrupt {
    /// Hardware interrupt ID (INTID).
    pub intid: u32,
    pub trigger: Trigger,
    /// Per-CPU interrupt (PPI) vs shared (SPI).
    pub per_cpu: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InterruptError {
    UnsupportedType,
    NumberOutOfRange,
    BadTriggerFlags,
}

/// Decode one 3-cell GIC interrupt specifier.
pub fn decode_gic_interrupt(cells: [u32; 3]) -> Result<DecodedInterrupt, InterruptError> {
    let [kind, number, flags] = cells;
    let (intid, per_cpu) = match kind {
        IRQ_TYPE_SPI => {
            if number >= 988 {
                return Err(InterruptError::NumberOutOfRange);
            }
            (SPI_BASE + number, false)
        }
        IRQ_TYPE_PPI => {
            if number >= 16 {
                return Err(InterruptError::NumberOutOfRange);
            }
            (PPI_BASE + number, true)
        }
        _ => return Err(InterruptError::UnsupportedType),
    };
    let trigger = match flags & 0xF {
        IRQ_FLAG_EDGE_RISING => Trigger::EdgeRising,
        IRQ_FLAG_EDGE_FALLING => Trigger::EdgeFalling,
        x if x == IRQ_FLAG_EDGE_RISING | IRQ_FLAG_EDGE_FALLING => Trigger::EdgeBoth,
        IRQ_FLAG_LEVEL_HIGH => Trigger::LevelHigh,
        IRQ_FLAG_LEVEL_LOW => Trigger::LevelLow,
        _ => return Err(InterruptError::BadTriggerFlags),
    };
    // Bits above the trigger nibble are not defined by the
    // binding; refuse rather than guess.
    if flags & !0xF != 0 {
        return Err(InterruptError::BadTriggerFlags);
    }
    Ok(DecodedInterrupt {
        intid,
        trigger,
        per_cpu,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spi_and_ppi_translation() {
        let spi = decode_gic_interrupt([IRQ_TYPE_SPI, 5, IRQ_FLAG_LEVEL_HIGH]).expect("spi");
        assert_eq!(spi.intid, 37);
        assert!(!spi.per_cpu);
        let ppi = decode_gic_interrupt([IRQ_TYPE_PPI, 14, IRQ_FLAG_EDGE_RISING]).expect("ppi");
        assert_eq!(ppi.intid, 30);
        assert!(ppi.per_cpu);
    }

    #[test]
    fn malformed_refused() {
        assert_eq!(
            decode_gic_interrupt([2, 0, IRQ_FLAG_LEVEL_HIGH]),
            Err(InterruptError::UnsupportedType)
        );
        assert_eq!(
            decode_gic_interrupt([IRQ_TYPE_PPI, 16, IRQ_FLAG_LEVEL_HIGH]),
            Err(InterruptError::NumberOutOfRange)
        );
        assert_eq!(
            decode_gic_interrupt([IRQ_TYPE_SPI, 0, 0]),
            Err(InterruptError::BadTriggerFlags)
        );
        assert_eq!(
            decode_gic_interrupt([IRQ_TYPE_SPI, 0, IRQ_FLAG_LEVEL_HIGH | 0x10]),
            Err(InterruptError::BadTriggerFlags)
        );
    }
}
