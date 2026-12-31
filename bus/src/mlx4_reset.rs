// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ConnectX-3 PF ownership/reset sequence from Linux mlx4 main.c/reset.c.
//! PCI header restoration stays kernel-owned, including for module drivers.
use crate::{BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, CapError, CapOp, Write};

use crate::pci::{self, PciError};

const OWNER: u64 = 0x8069c;
const SEMAPHORE: u64 = 0xf03fc;
const RESET: u64 = 0xf0010;

trait Access {
    fn cfg_read(&mut self, offset: u16) -> Result<u32, PciError>;
    fn cfg_write(&mut self, offset: u16, value: u32) -> Result<(), PciError>;
    fn mmio_read(&mut self, offset: u64) -> u32;
    fn mmio_write(&mut self, offset: u64, value: u32);
    fn wait_semaphore(&mut self) -> bool;
    fn wait_reset(&mut self) -> bool;
}

fn reset(io: &mut impl Access, express: Option<u16>) -> Result<(), PciError> {
    // This register atomically claims ownership on a successful zero read.
    if io.mmio_read(OWNER) != 0 {
        return Err(PciError::NotReady);
    }
    let result = (|| {
        let mut header = [0u32; 64];
        for (index, word) in header.iter_mut().enumerate() {
            // Linux skips these device-specific config dwords.
            if index != 22 && index != 23 {
                *word = io.cfg_read(index as u16 * 4)?;
            }
        }
        if !io.wait_semaphore() {
            return Err(PciError::NotReady);
        }
        io.mmio_write(RESET, 1u32.to_be());
        // One second with no device accesses, then at most two seconds
        // waiting for PCI vendor ID to return, as required by reset.c.
        if !io.wait_reset() {
            return Err(PciError::NotReady);
        }
        if let Some(cap) = express {
            for offset in [cap + 8, cap + 16] {
                // Linux writes the 16-bit control, preserving RW1C status.
                io.cfg_write(offset, header[offset as usize / 4] & 0xffff)?;
            }
        }
        for (index, &word) in header[..16].iter().enumerate() {
            if index != 1 {
                io.cfg_write(index as u16 * 4, word)?;
            }
        }
        // Decode/mastering restored only after all BAR addresses.
        io.cfg_write(4, header[1])
    })();
    if result.is_err() {
        // Linux frees PF ownership on failed initial load. A reset that
        // disappeared may ignore this MMIO write; no DMA has been allocated.
        io.mmio_write(OWNER, 0);
    }
    result
}

struct Hardware<'a> {
    cap: &'a Cap<BusDeviceCap, Write>,
    device: &'a BusDevice,
    bar: MmioRegion,
}
impl Access for Hardware<'_> {
    fn cfg_read(&mut self, offset: u16) -> Result<u32, PciError> {
        pci::read_config32(self.cap, self.device, offset)
    }
    fn cfg_write(&mut self, offset: u16, value: u32) -> Result<(), PciError> {
        pci::write_config32(self.cap, self.device, offset, value)
    }
    fn mmio_read(&mut self, offset: u64) -> u32 {
        // SAFETY: reset() only uses aligned, validated BAR0 registers.
        unsafe { self.bar.read32(offset) }
    }
    fn mmio_write(&mut self, offset: u64, value: u32) {
        // SAFETY: current device authority covers this bounded reset protocol.
        unsafe { self.bar.write32(offset, value) };
    }
    fn wait_semaphore(&mut self) -> bool {
        narf_scheduler::responsive_spin_until(
            || self.mmio_read(SEMAPHORE) == 0,
            narf_time::Deadline::after_ms(10_000),
        )
    }
    fn wait_reset(&mut self) -> bool {
        let _ =
            narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(1_000));
        narf_scheduler::responsive_spin_until(
            || self.cfg_read(0).is_ok_and(|id| id as u16 != 0xffff),
            narf_time::Deadline::after_ms(2_000),
        )
    }
}

/// Reset an exclusively owned, fresh ConnectX-3 PF before firmware commands.
/// Caller has parked the function in D0 and has no live DMA or IRQ resources.
/// The kernel captures/restores PCI state; no module supplies config values.
pub fn reset_pf(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<(), PciError> {
    struct Reset<'a>(&'a BusDevice);
    impl CapOp<BusDeviceCap, Write> for Reset<'_> {
        type Output = Result<(), PciError>;
        fn execute(self, cap: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
            Ok((|| {
                if self.0.id.vendor != 0x15b3 || ![0x1003, 0x1007].contains(&self.0.id.device) {
                    return Err(PciError::NotReady);
                }
                let _nested = narf_scheduler::sleep_pumps::block_nested();
                // SAFETY: exclusive fresh-probe authority is held by this invocation.
                let bar = unsafe { crate::map_bar(self.0, 0) }.map_err(|_| PciError::NotReady)?;
                if bar.len < SEMAPHORE + 4 {
                    return Err(PciError::NotReady);
                }
                // SAFETY: current device authority encloses the capability walk.
                let express = unsafe { crate::pci_cap::find_cap(self.0, 0x10) }
                    .map_err(|_| PciError::NotReady)?;
                let express = express.map(|offset| offset as u16);
                if express.is_some_and(|offset| !(0x40..=0xec).contains(&offset) || offset % 4 != 0)
                {
                    return Err(PciError::BadOffset);
                }
                pci::set_command(cap, self.0, pci::cmd::MEM_SPACE)?;
                reset(
                    &mut Hardware {
                        cap,
                        device: self.0,
                        bar,
                    },
                    express,
                )
            })())
        }
    }
    cap.invoke(Reset(device)).map_err(PciError::from)?
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};
    #[derive(Default)]
    struct Model {
        reads: Vec<u16>,
        writes: Vec<(u16, u32)>,
        mmio: Vec<(u64, u32)>,
        occupied: bool,
        semaphore_timeout: bool,
        reset_timeout: bool,
    }
    impl Access for Model {
        fn cfg_read(&mut self, offset: u16) -> Result<u32, PciError> {
            self.reads.push(offset);
            Ok(0xa5000000 | u32::from(offset))
        }
        fn cfg_write(&mut self, offset: u16, value: u32) -> Result<(), PciError> {
            self.writes.push((offset, value));
            Ok(())
        }
        fn mmio_read(&mut self, _: u64) -> u32 {
            u32::from(self.occupied)
        }
        fn mmio_write(&mut self, offset: u64, value: u32) {
            self.mmio.push((offset, value));
        }
        fn wait_semaphore(&mut self) -> bool {
            !self.semaphore_timeout
        }
        fn wait_reset(&mut self) -> bool {
            !self.reset_timeout
        }
    }
    fn protocol() -> TestResult {
        if crate::driver_match::module_mlx4_reset(u64::MAX, u64::MAX, false) != -19 {
            return TestResult::Fail("mlx4 reset accepted an unknown module owner/token");
        }
        let mut model = Model::default();
        if reset(&mut model, Some(0x60)).is_err()
            || model.reads.len() != 62
            || model.reads.contains(&88)
            || model.reads.contains(&92)
            || model.mmio != [(RESET, 0x01000000)]
            || model.writes[..2] != [(0x68, 0x68), (0x70, 0x70)]
            || model.writes.last() != Some(&(4, 0xa5000004))
            || model.writes.len() != 18
        {
            return TestResult::Fail("mlx4 Linux PCI reset/restore sequence");
        }
        for (occupied, semaphore_timeout, reset_timeout) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let mut model = Model {
                occupied,
                semaphore_timeout,
                reset_timeout,
                ..Default::default()
            };
            if reset(&mut model, None).is_ok()
                || !model.writes.is_empty()
                || (occupied && (!model.reads.is_empty() || !model.mmio.is_empty()))
                || (semaphore_timeout && model.mmio.iter().any(|&(off, _)| off == RESET))
            {
                return TestResult::Fail("mlx4 failed reset continued initialization");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/mlx4_reset", protocol);
}
