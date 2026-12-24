// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! I2C fingerprint transactions (issue #924).
//!
//! The I2C half of the non-USB fingerprint gap: register
//! transactions over a 7-bit address, with the repeated-start
//! read shape these sensors use and NAK classification that
//! separates absent device from busy device.

/// Reserved I2C address ranges that are never a reader.
pub fn valid_reader_address(addr: u8) -> bool {
    // 7-bit, excluding general-call/reserved 0x00-0x07 and
    // the 0x78-0x7F reserved block (10-bit addressing etc).
    (0x08..=0x77).contains(&addr)
}

/// One I2C transaction plan.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum I2cTransaction {
    /// Write register then value bytes.
    Write { addr: u8, register: u8, len: usize },
    /// Write register, repeated start, read `len` bytes.
    Read { addr: u8, register: u8, len: usize },
}

pub const I2C_MAX_TRANSFER: usize = 1024;

impl I2cTransaction {
    pub fn write(addr: u8, register: u8, len: usize) -> Option<Self> {
        if !valid_reader_address(addr) || len == 0 || len > I2C_MAX_TRANSFER {
            return None;
        }
        Some(Self::Write {
            addr,
            register,
            len,
        })
    }

    pub fn read(addr: u8, register: u8, len: usize) -> Option<Self> {
        if !valid_reader_address(addr) || len == 0 || len > I2C_MAX_TRANSFER {
            return None;
        }
        Some(Self::Read {
            addr,
            register,
            len,
        })
    }

    /// Address byte on the wire, R/W bit included.
    pub fn address_byte(&self, read_phase: bool) -> u8 {
        let addr = match self {
            Self::Write { addr, .. } | Self::Read { addr, .. } => *addr,
        };
        (addr << 1) | read_phase as u8
    }

    /// Reads use repeated start so the register pointer cannot
    /// be stolen by another master between phases.
    pub fn uses_repeated_start(&self) -> bool {
        matches!(self, Self::Read { .. })
    }
}

/// NAK classification: address NAK means no device (or it is
/// asleep); data NAK mid-transfer means busy/retry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NakClass {
    DeviceAbsent,
    BusyRetry,
    Completed,
}

pub fn classify_nak(address_acked: bool, data_acked: bool) -> NakClass {
    if !address_acked {
        NakClass::DeviceAbsent
    } else if !data_acked {
        NakClass::BusyRetry
    } else {
        NakClass::Completed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_validation() {
        assert!(valid_reader_address(0x28));
        assert!(!valid_reader_address(0x00));
        assert!(!valid_reader_address(0x07));
        assert!(!valid_reader_address(0x78));
        assert!(!valid_reader_address(0x80));
    }

    #[test]
    fn transaction_shapes() {
        let r = I2cTransaction::read(0x28, 0x10, 64).expect("read");
        assert!(r.uses_repeated_start());
        assert_eq!(r.address_byte(false), 0x50);
        assert_eq!(r.address_byte(true), 0x51);
        assert_eq!(I2cTransaction::write(0x28, 0x10, 0), None);
        assert_eq!(I2cTransaction::read(0x02, 0x10, 1), None);
        assert_eq!(classify_nak(false, false), NakClass::DeviceAbsent);
        assert_eq!(classify_nak(true, false), NakClass::BusyRetry);
        assert_eq!(classify_nak(true, true), NakClass::Completed);
    }
}
