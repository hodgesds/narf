// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the chip code needs of the system, in `tg3.ko`: the device KABI by way
//! of the shared wired-NIC module platform.

use crate::datapath::MIN_MMIO_LEN;
use crate::platform::{self, ffi, network, wake, BusDevice, MmioRegion};

/// For the register state, which its holder keeps for as long as a reset takes.
pub use crate::platform::Lock as HwLock;
pub use crate::platform::{time::Deadline, DmaBuffer, Lock};

unsafe extern "C" {
    /// KSYMTAB: read the aligned config dword `offset` (0x40..=0xffc).
    fn narf_pci_config_read32(dev: u64, offset: u16, out: *mut u32) -> i32;
    /// KSYMTAB: write the vendor config dword `offset` (0x40..0x100,
    /// outside the kernel-owned capabilities).
    fn narf_pci_config_write32(dev: u64, offset: u16, value: u32) -> i32;
}

/// BAR0 holds the registers.
const BAR_REGS: u8 = 0;

pub fn udelay(us: u64) {
    // SAFETY: a bounded busy-wait; the KABI only advances time.
    let _ = unsafe { ffi::narf_udelay(us * 1_000) };
}

/// The function that the probe was given, with its registers.
pub struct Host {
    device: BusDevice,
    mmio: MmioRegion,
}

impl Host {
    /// Take the function out of its probe state and map its registers.
    pub fn new(device: BusDevice) -> Result<Self, i32> {
        device.prepare()?;
        device.enable()?;
        // SAFETY: this probe owns the device context and its BAR grant.
        let mmio = unsafe { platform::map_bar(&device, BAR_REGS) }.map_err(|()| -5)?;
        if platform::mmio_len(&mmio).is_none_or(|len| len < MIN_MMIO_LEN) {
            return Err(-19);
        }
        Ok(Self { device, mmio })
    }

    pub fn token(&self) -> u64 {
        self.device.token
    }

    /// `off` is an aligned register below [`MIN_MMIO_LEN`].
    pub fn read32(&self, off: u64) -> u32 {
        // SAFETY: `new` checked the length against the mapped BAR0.
        unsafe { self.mmio.read32(off) }
    }

    /// `off` is an aligned register below [`MIN_MMIO_LEN`].
    pub fn write32(&self, off: u64, value: u32) {
        // SAFETY: as for `read32`.
        unsafe { self.mmio.write32(off, value) }
    }

    /// The kernel refused an access.
    pub fn failed(&self) -> bool {
        self.mmio.failed()
    }

    pub fn cfg_read(&self, offset: u16) -> Result<u32, i32> {
        let mut value = 0;
        // SAFETY: live output; the KABI checks the token and the window.
        platform::result(unsafe { narf_pci_config_read32(self.token(), offset, &mut value) })?;
        Ok(value)
    }

    pub fn cfg_write(&self, offset: u16, value: u32) -> Result<(), i32> {
        // SAFETY: the KABI checks the token and refuses kernel-owned
        // config dwords; 0x68 and 0x70 are tg3 vendor registers.
        platform::result(unsafe { narf_pci_config_write32(self.token(), offset, value) })
    }

    /// Clear, then set PCI command bits; returns the resulting command word.
    pub fn pci_command(&self, clear: u16, set: u16) -> Result<u16, i32> {
        let mut command = 0;
        // SAFETY: live output; the KABI checks device authority and the
        // bits a module may change.
        platform::result(unsafe { ffi::narf_pci_command(self.token(), clear, set, &mut command) })?;
        Ok(command)
    }

    /// Coherent memory whose bus addresses fit in 32 bits.
    pub fn alloc_dma32(&self, len: usize) -> Result<DmaBuffer, i32> {
        platform::alloc_dma_masked(&self.device, len, 32).map_err(|()| -12)
    }

    /// Hand a received frame to the stack.
    pub fn deliver(&self, frame: &mut [u8]) {
        network::deliver(self.token(), frame);
    }

    pub fn tx_complete(&self, packets: u32, bytes: u64) -> Result<(), i32> {
        network::tx_complete(self.token(), packets, bytes)
    }

    /// Let no more frames come in until [`Self::tx_reset`].
    pub fn tx_quiesce(&self) -> Result<(), i32> {
        network::tx_quiesce(self.token())
    }

    /// The transmit ring is empty again; frames may come if it is `running`.
    pub fn tx_reset(&self, running: bool) -> Result<(), i32> {
        network::tx_reset(self.token(), running)
    }

    /// `device_can_wakeup`: the switch refuses a function that cannot. The
    /// platform sets it as the driver's options say when it publishes them.
    pub fn can_wake(&self) -> bool {
        wake::set_wakeup_enable(self.token(), true)
    }

    /// `device_set_wakeup_enable`, then `device_may_wakeup`.
    pub fn set_wake(&self, enable: bool) -> bool {
        wake::set_wakeup_enable(self.token(), enable) && enable
    }
}
