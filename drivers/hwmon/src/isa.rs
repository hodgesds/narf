// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux sources: drivers/hwmon/it87.c (`superio_enter`,
// `it87_read_value`) and drivers/hwmon/nct6775-platform.c (`superio_enter`,
// `nct6775_reg_read`), v7.4.

//! What the drivers of Super I/O chips have in common: the configuration
//! ports, which every driver of such a chip uses in turn, and the index and
//! data port of the hardware monitor, which its driver has for itself.

use narf_bus::{PortClaim, PortRegion};
use narf_lib::sync::IrqSafeSpinLock;

/// The configuration ports of a Super I/O chip, while this driver has them.
/// Its registers are per chip and not per driver, so nobody else may enter
/// the configuration mode before this one has left it.
#[derive(Debug)]
pub struct SuperIo {
    claim: PortClaim,
}

impl SuperIo {
    /// Wait for the ports at `index` (`request_muxed_region`). `None` when
    /// somebody holds them for good, or there are no ports.
    pub fn claim(index: u16, driver: &str) -> Option<Self> {
        narf_scheduler::block_on(narf_bus::claim_ports_muxed(index, 2, driver))
            .ok()
            .map(|claim| Self { claim })
    }

    /// The first port of the pair.
    pub fn base(&self) -> u16 {
        self.claim.region().base()
    }

    /// Write to the index port alone, as the keys of the configuration mode
    /// are.
    pub fn index(&self, value: u8) {
        // SAFETY: this driver has the ports, and the caller knows the chip.
        unsafe { self.claim.region().write8(0, value) }
    }

    pub fn write(&self, register: u8, value: u8) {
        self.index(register);
        // SAFETY: as in `index`.
        unsafe { self.claim.region().write8(1, value) }
    }

    pub fn read(&self, register: u8) -> u8 {
        self.index(register);
        // SAFETY: as in `index`. A read of the data port has no effect.
        unsafe { self.claim.region().read8(1) }
    }

    /// A register pair, high byte first (`superio_inw`).
    pub fn read16(&self, register: u8) -> u16 {
        u16::from_be_bytes([self.read(register), self.read(register + 1)])
    }
}

/// The index and data port of a hardware monitor, which the driver holds. The
/// chip has one index register, so an access is one critical section.
#[derive(Debug)]
pub struct IndexData {
    claim: PortClaim,
    lock: IrqSafeSpinLock<()>,
}

impl IndexData {
    /// Claim the pair at `index` (`devm_request_region`).
    pub fn claim(index: u16, driver: &str) -> Option<Self> {
        narf_bus::claim_ports(index, 2, driver)
            .ok()
            .map(|claim| Self {
                claim,
                lock: IrqSafeSpinLock::new(()),
            })
    }

    /// The first port of the pair.
    pub fn base(&self) -> u16 {
        self.claim.region().base()
    }

    /// Several accesses that belong together, such as the choice of a bank
    /// and what follows it.
    pub fn locked<R>(&self, access: impl FnOnce(&Pair) -> R) -> R {
        let _held = self.lock.lock();
        access(&Pair(self.claim.region()))
    }

    pub fn read(&self, register: u8) -> u8 {
        self.locked(|pair| pair.read(register))
    }

    pub fn write(&self, register: u8, value: u8) {
        self.locked(|pair| pair.write(register, value));
    }
}

/// The ports of an [`IndexData`] whose lock is held.
#[derive(Debug)]
pub struct Pair(PortRegion);

impl Pair {
    pub fn read(&self, register: u8) -> u8 {
        // SAFETY: the driver holds the ports of the chip that it found, and
        // the lock keeps the index in place.
        unsafe {
            self.0.write8(0, register);
            self.0.read8(1)
        }
    }

    pub fn write(&self, register: u8, value: u8) {
        // SAFETY: as in `read`.
        unsafe {
            self.0.write8(0, register);
            self.0.write8(1, value);
        }
    }
}
