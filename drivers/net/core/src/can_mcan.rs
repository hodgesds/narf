// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! M_CAN nominal bit timing (issue #1060).
//!
//! Frame codec, filters and error frames landed; the
//! controller is the remainder and M_CAN is the common IP.
//! NBTP is its nominal bit-timing register (Bosch M_CAN
//! user manual): fields store value-minus-one, which this
//! codec hides and validates.

/// M_CAN NBTP register (fields stored minus one on wire).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct McanNbtp {
    /// Nominal TSEG2 minus one (bits 6:0).
    pub ntseg2_field: u32,
    /// Nominal TSEG1 minus one (bits 15:8).
    pub ntseg1_field: u32,
    /// Nominal baud prescaler minus one (bits 24:16).
    pub nbrp_field: u32,
    /// Nominal SJW minus one (bits 31:25).
    pub nsjw_field: u32,
}

impl McanNbtp {
    /// Encode to the hardware word. `None` when any field
    /// overflows its width — a truncated descriptor is worse
    /// than a refused one, so nothing is masked silently.
    pub fn encode(&self) -> Option<u32> {
        if self.ntseg2_field >= (1u32 << 7) {
            return None;
        }
        if self.ntseg1_field >= (1u32 << 8) {
            return None;
        }
        if self.nbrp_field >= (1u32 << 9) {
            return None;
        }
        if self.nsjw_field >= (1u32 << 7) {
            return None;
        }
        Some(
            self.ntseg2_field
                | (self.ntseg1_field << 8)
                | (self.nbrp_field << 16)
                | (self.nsjw_field << 25),
        )
    }

    /// Decode a hardware word. Reserved bits are ignored on
    /// read (forward compatibility); fields are extracted at
    /// their documented positions.
    pub fn decode(word: u32) -> Self {
        Self {
            ntseg2_field: (word & 0x7f),
            ntseg1_field: ((word >> 8) & 0xff),
            nbrp_field: ((word >> 16) & 0x1ff),
            nsjw_field: ((word >> 25) & 0x7f),
        }
    }

    /// Actual segment lengths (stored value + 1).
    pub fn tseg1(&self) -> u32 {
        self.ntseg1_field + 1
    }
    pub fn tseg2(&self) -> u32 {
        self.ntseg2_field + 1
    }
    pub fn sjw(&self) -> u32 {
        self.nsjw_field + 1
    }
    pub fn prescaler(&self) -> u32 {
        self.nbrp_field + 1
    }

    /// Bit time in time quanta: sync segment (1) + TSEG1 +
    /// TSEG2.
    pub fn bit_time_tq(&self) -> u32 {
        1 + self.tseg1() + self.tseg2()
    }

    /// Sample point in permille of the bit time.
    pub fn sample_point_permille(&self) -> u32 {
        (1 + self.tseg1()) * 1000 / self.bit_time_tq()
    }

    /// Validation: SJW must not exceed TSEG2 (the resync jump
    /// cannot overrun the phase segment it adjusts).
    pub fn validate(&self) -> Result<(), NbtpError> {
        if self.sjw() > self.tseg2() {
            return Err(NbtpError::SjwExceedsTseg2);
        }
        Ok(())
    }

    /// Baud rate for a CAN clock, Hz.
    pub fn baud_hz(&self, clock_hz: u32) -> u32 {
        clock_hz / (self.prescaler() * self.bit_time_tq())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> McanNbtp {
        McanNbtp {
            ntseg2_field: 3,
            ntseg1_field: 12,
            nbrp_field: 0,
            nsjw_field: 3,
        }
    }

    #[test]
    fn round_trip() {
        let v = sample();
        let word = v.encode().expect("sample encodes");
        assert_eq!(McanNbtp::decode(word), v);
    }

    #[test]
    fn overflow_refused() {
        let mut v = sample();
        v.ntseg2_field = 1 << 7;
        assert_eq!(v.encode(), None);
    }

    #[test]
    fn zero_word_decodes_zeroed() {
        let v = McanNbtp::decode(0);
        assert_eq!(v.encode(), Some(0));
    }

    #[test]
    fn timing_math() {
        // TSEG1=13, TSEG2=4: 18 tq bit, sample at 14/18.
        let n = sample();
        assert_eq!(n.bit_time_tq(), 18);
        assert_eq!(n.sample_point_permille(), 777);
        assert_eq!(n.validate(), Ok(()));
        assert_eq!(n.baud_hz(18_000_000), 1_000_000);
        let mut bad = sample();
        bad.nsjw_field = 10;
        assert_eq!(bad.validate(), Err(NbtpError::SjwExceedsTseg2));
    }
}

/// Why an NBTP value is refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NbtpError {
    SjwExceedsTseg2,
}
