// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

//! `narf_bus` for the module: the PCI types over the KABI.
//!
//! The same names and shapes the built-in driver is written against
//! (`bus/src/{addr,device,bar,pci,driver_match}.rs`), so the shared
//! register code (`efuse.rs`, `power.rs`, `publication.rs`, `pci_park.rs`)
//! and, in the next slice, the PCI owner build unchanged in the `.ko`.
//! The mapping itself stays in the kernel: a [`MmioRegion`] is a BAR
//! handle plus the binding generation that mapped it, and every access is
//! a bounds-checked `narf_mmio_*` export on the bound function. A region
//! whose generation is no longer the live binding (unbind, rebind, unload
//! of a previous function) reads all-ones and drops writes — it can never
//! reach a later function that happens to reuse the token or handle.
//!
//! Linux reference: `drivers/net/wireless/realtek/rtw88/pci.c`
//! (`rtw_pci_probe`, `rtw_pci_io_mapping` with `bar_id = 2`).

use core::fmt;

use super::narf_capabilities::{Cap, Write};
use super::narf_lib::sync::IrqSafeSpinLock;
use super::{binding, binding_current, ffi, Transport};

/// PCIe ECAM coordinates (`narf_bus::PcieAddr`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PcieAddr {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PcieAddr {
    pub const fn new(segment: u16, bus: u8, device: u8, function: u8) -> Self {
        Self {
            segment,
            bus,
            device,
            function,
        }
    }

    /// ECAM offset for this B/D/F relative to the segment's ECAM base.
    pub const fn ecam_offset(self) -> u64 {
        ((self.bus as u64) << 20) | ((self.device as u64) << 15) | ((self.function as u64) << 12)
    }
}

impl fmt::Debug for PcieAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04x}:{:02x}:{:02x}.{}",
            self.segment, self.bus, self.device, self.function
        )
    }
}

/// A bus address (`narf_bus::BusAddr`). PCIe is the only bus the module's
/// PCI binding claims; the built-in `Mmio` variant has no module user.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BusAddr {
    Pcie(PcieAddr),
}

impl fmt::Debug for BusAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BusAddr::Pcie(addr) => write!(f, "pcie:{addr:?}"),
        }
    }
}

/// Vendor/device identification (`narf_bus::DeviceId`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceId {
    pub vendor: u16,
    pub device: u16,
    pub class: u32,
    pub subsystem_vendor: u16,
    pub subsystem_id: u16,
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DeviceId({:04x}:{:04x}, class={:06x}, subsys={:04x}:{:04x})",
            self.vendor, self.device, self.class, self.subsystem_vendor, self.subsystem_id
        )
    }
}

/// Transport extras (`narf_bus::BusKind`). `cfg_phys` is 0 in the module:
/// the kernel owns the ECAM window and config access crosses the KABI
/// (`narf_pci_config_read32`, `narf_pci_command`), never a raw mapping.
#[derive(Clone, Copy, Debug)]
pub enum BusKind {
    Pcie { addr: PcieAddr, cfg_phys: u64 },
}

/// An enumerated bus device (`narf_bus::BusDevice`).
#[derive(Clone, Copy, Debug)]
pub struct BusDevice {
    pub addr: BusAddr,
    pub id: DeviceId,
    pub kind: BusKind,
}

/// The per-device authority object (`narf_bus::BusDeviceCap`). The module
/// capability that names it carries the binding generation as its id
/// (`pci_kabi.rs` mints it), and every `pci::` entry below re-checks that
/// generation against the live binding before crossing the KABI — the
/// module-side counterpart of the built-in epoch check, with the kernel
/// re-validating the device context on each export as well.
#[derive(Clone, Copy, Debug)]
pub struct BusDeviceCap;

/// Type-decode of a single BAR slot (`narf_bus::BarKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarKind {
    Mmio32 { prefetchable: bool },
    Mmio64 { prefetchable: bool },
    Io,
}

/// One decoded BAR (`narf_bus::Bar`).
#[derive(Clone, Copy, Debug)]
pub struct Bar {
    pub idx: u8,
    pub kind: BarKind,
    pub phys: u64,
    pub size: u64,
}

/// BAR-decode error surface (`narf_bus::BarError`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarError {
    OutOfRange,
    NotPcie,
    Unimplemented,
    MappingFailed,
    ConfigFailed,
}

/// Six BAR slots (`narf_bus::NUM_BARS`).
pub const NUM_BARS: u8 = 6;

/// Why a probe failed (`narf_bus::ProbeError`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeError {
    NoMemory,
    BadDevice,
    NotForThisDriver,
    Other(&'static str),
}

/// The bound PCI function's identity, recorded by `pci_kabi.rs` at bind so
/// the `pci::` entries can prove a caller is naming the bound function,
/// not merely holding some capability. Cleared on unbind; the generation
/// stamp makes a stale record inert even if a clear is missed.
static BOUND_PCI: IrqSafeSpinLock<Option<(u64, BusDevice)>> = IrqSafeSpinLock::new(None);

/// Record the bound function under `generation` (`pci_kabi.rs` only).
pub(crate) fn record_bound_pci(generation: u64, device: BusDevice) {
    *BOUND_PCI.lock() = Some((generation, device));
}

/// Forget the bound function if it is still `generation`'s record.
pub(crate) fn clear_bound_pci(generation: u64) {
    let mut bound = BOUND_PCI.lock();
    if bound.is_some_and(|(gen, _)| gen == generation) {
        *bound = None;
    }
}

/// The live PCI binding a `pci::` call may act on: the capability's
/// generation is current, the transport is PCI, and `device` is the exact
/// function recorded at bind (address and id). Returns its token.
fn live_token(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Option<u64> {
    let (token, generation, transport) = binding()?;
    if transport != Transport::Pci || cap.id() != generation {
        return None;
    }
    let bound = *BOUND_PCI.lock();
    match bound {
        Some((gen, recorded))
            if gen == generation && recorded.addr == device.addr && recorded.id == device.id =>
        {
            Some(token)
        }
        _ => None,
    }
}

/// A mapped BAR as the register code sees it (`narf_bus::MmioRegion`):
/// a length and 8/16/32-bit accessors. The mapping stays in the kernel;
/// every access is a bounds-checked export, so an out-of-range read
/// returns all-ones and an out-of-range write is dropped, exactly as a
/// dead function reads built in.
#[derive(Clone, Copy, Debug)]
pub struct MmioRegion {
    pub len: u64,
    bar: u64,
    dev: u64,
    generation: u64,
}

impl MmioRegion {
    /// The BAR handle `narf_bar_map_control` returned for the current PCI
    /// binding, `len` bytes long. A region built with no live PCI binding
    /// is inert (generation 0 never matches).
    pub(crate) fn new(bar: u64, len: u64) -> Self {
        match binding() {
            Some((dev, generation, Transport::Pci)) => Self {
                len,
                bar,
                dev,
                generation,
            },
            _ => Self {
                len,
                bar,
                dev: 0,
                generation: 0,
            },
        }
    }

    fn live(&self) -> bool {
        self.bar != 0 && binding_current(self.dev, self.generation)
    }

    /// # Safety
    /// `offset` names a readable register of the BAR.
    pub unsafe fn read8(&self, offset: u64) -> u8 {
        let mut value = u8::MAX;
        if self.live() {
            // SAFETY: `value` is a live local; the kernel bounds-checks.
            let _ = unsafe { ffi::narf_mmio_read8(self.dev, self.bar, offset, &mut value) };
        }
        value
    }

    /// # Safety
    /// `offset` names a readable, 2-byte-aligned register of the BAR.
    pub unsafe fn read16(&self, offset: u64) -> u16 {
        let mut value = u16::MAX;
        if self.live() {
            // SAFETY: as `read8`.
            let _ = unsafe { ffi::narf_mmio_read16(self.dev, self.bar, offset, &mut value) };
        }
        value
    }

    /// # Safety
    /// `offset` names a readable, 4-byte-aligned register of the BAR.
    pub unsafe fn read32(&self, offset: u64) -> u32 {
        let mut value = u32::MAX;
        if self.live() {
            // SAFETY: as `read8`.
            let _ = unsafe { ffi::narf_mmio_read32(self.dev, self.bar, offset, &mut value) };
        }
        value
    }

    /// # Safety
    /// `offset` names a writable register of the BAR.
    pub unsafe fn write8(&self, offset: u64, value: u8) {
        if self.live() {
            // SAFETY: argument-only call; the kernel bounds-checks.
            let _ = unsafe { ffi::narf_mmio_write8(self.dev, self.bar, offset, value) };
        }
    }

    /// # Safety
    /// `offset` names a writable, 2-byte-aligned register of the BAR.
    pub unsafe fn write16(&self, offset: u64, value: u16) {
        if self.live() {
            // SAFETY: as `write8`.
            let _ = unsafe { ffi::narf_mmio_write16(self.dev, self.bar, offset, value) };
        }
    }

    /// # Safety
    /// `offset` names a writable, 4-byte-aligned register of the BAR.
    pub unsafe fn write32(&self, offset: u64, value: u32) {
        if self.live() {
            // SAFETY: as `write8`.
            let _ = unsafe { ffi::narf_mmio_write32(self.dev, self.bar, offset, value) };
        }
    }
}

/// Map BAR `idx` of the bound function with Device (uncached) attributes
/// (`narf_bus::map_bar_control`, over `narf_bar_map_control`): the control
/// register window, BAR2 for every rtw88 chip (Linux `rtw_pci_io_mapping`,
/// `bar_id = 2`). The caller owns the command-register policy around the
/// sizing cycle (`pci_park::map_bar_control`), as built in.
///
/// # Safety
/// The caller owns this function's PCI configuration and BARs exclusively
/// and has parked memory decode and bus mastering for the sizing cycle.
pub unsafe fn map_bar_control(device: &BusDevice, idx: u8) -> Result<MmioRegion, BarError> {
    if idx >= NUM_BARS {
        return Err(BarError::OutOfRange);
    }
    let Some((token, generation, Transport::Pci)) = binding() else {
        return Err(BarError::NotPcie);
    };
    let bound = *BOUND_PCI.lock();
    if !matches!(bound, Some((gen, recorded)) if gen == generation && recorded.addr == device.addr)
    {
        return Err(BarError::NotPcie);
    }
    // SAFETY: argument-only call on the bound function's token.
    let bar = unsafe { ffi::narf_bar_map_control(token, idx) };
    if bar == 0 {
        return Err(BarError::MappingFailed);
    }
    let mut len = 0u64;
    // SAFETY: `len` is a live local.
    if unsafe { ffi::narf_bar_len(token, bar, &mut len) } != 0 || len == 0 {
        return Err(BarError::Unimplemented);
    }
    Ok(MmioRegion::new(bar, len))
}

/// PCI configuration space over the KABI (`narf_bus::pci`).
pub mod pci {
    use super::{live_token, BusDevice, BusDeviceCap};
    use crate::rtw88::platform::ffi;
    use crate::rtw88::platform::narf_capabilities::{Cap, Write};

    /// Command register bits (`narf_bus::pci::cmd`).
    pub mod cmd {
        pub const IO_SPACE: u16 = 1 << 0;
        pub const MEM_SPACE: u16 = 1 << 1;
        pub const BUS_MASTER: u16 = 1 << 2;
        pub const INTX_DISABLE: u16 = 1 << 10;
    }

    /// Configuration access error (`narf_bus::pci::PciError`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PciError {
        AuthorityRevoked,
        NotPcie,
        CapNotPresent,
        BadOffset,
        NotReady,
    }

    /// Read one config dword (`narf_pci_config_read32`). The kernel
    /// re-validates the token; the generation/identity check above it is
    /// what keeps a stale capability from naming a later function.
    pub fn read_config32(
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
        offset: u16,
    ) -> Result<u32, PciError> {
        if offset % 4 != 0 || u32::from(offset) + 4 > 4096 {
            return Err(PciError::BadOffset);
        }
        let token = live_token(cap, device).ok_or(PciError::AuthorityRevoked)?;
        let mut value = u32::MAX;
        // SAFETY: `value` is a live local.
        match unsafe { ffi::narf_pci_config_read32(token, offset, &mut value) } {
            0 => Ok(value),
            _ => Err(PciError::NotReady),
        }
    }

    fn command(
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
        clear: u16,
        set: u16,
    ) -> Result<u16, PciError> {
        let token = live_token(cap, device).ok_or(PciError::AuthorityRevoked)?;
        let mut value = u16::MAX;
        // SAFETY: `value` is a live local.
        match unsafe { ffi::narf_pci_command(token, clear, set, &mut value) } {
            0 => Ok(value),
            _ => Err(PciError::NotReady),
        }
    }

    /// The Command register, read without changing it.
    pub fn read_command(
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
    ) -> Result<u16, PciError> {
        command(cap, device, 0, 0)
    }

    /// OR `bits` into the Command register; returns the readback.
    pub fn set_command(
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
        bits: u16,
    ) -> Result<u16, PciError> {
        command(cap, device, 0, bits)
    }

    /// Clear `bits` from the Command register; returns the readback.
    pub fn clear_command(
        cap: &Cap<BusDeviceCap, Write>,
        device: &BusDevice,
        bits: u16,
    ) -> Result<u16, PciError> {
        command(cap, device, bits, 0)
    }
}
