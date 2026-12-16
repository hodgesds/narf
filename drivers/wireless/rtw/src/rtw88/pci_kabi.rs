// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

//! The module build's PCI binding (`rtw88.ko`, rtw88 PCIe).
//!
//! The bus half of the built-in `pci::probe` / `pci::bring_up`, over the
//! KABI instead of `narf-bus`, in Linux `rtw88/pci.c::rtw_pci_probe`
//! order:
//!
//! 1. `narf_pci_identity`: a Realtek rtw88 id (RTL8821CE/8822CE/8822BE),
//!    its subsystem ids and its BDF.
//! 2. The platform binding: one function at a time, stamped with a fresh
//!    generation (`platform::bind_device`); a second function, PCI or
//!    USB, is refused `-EBUSY` rather than replacing the live token.
//! 3. DMA retained on teardown (`narf_dma_retain_on_teardown`) before any
//!    ring address can be exposed: removal's quiescence proof is the PCI
//!    owner's, and until it lands an unload must never free memory the
//!    device may still own.
//! 4. `narf_pci_prepare_probe`: inherited decode and mastering parked,
//!    INTx disabled, D0, No Snoop cleared for coherent DMA.
//! 5. BAR2 sized and mapped with Device attributes while decode is parked,
//!    then memory decode on with bus mastering still off — the shared
//!    `pci_park::map_bar_control` policy, unchanged from the built-in
//!    (Linux `rtw_pci_io_mapping`, `bar_id = 2`). The window must cover
//!    the registers baseline power and EFUSE use.
//!
//! **The probe still refuses.** Steps 2–5 are [`bring_up_platform`], which
//! nothing calls yet: the PCI owner (`pci.rs`, `pci_firmware.rs`,
//! `firmware_native`, `sibling`, `native8822b`, `functions`) is still
//! built-in only, so a probed function would have no driver. Until that
//! slice lands, [`probe_c`] validates the identity and returns `-ENOSYS`
//! without binding, parking, mapping or allocating anything — the honest
//! registration-only refusal, now with the platform underneath it ready.
//! Bus mastering stays off until the packet owner enables it, as built
//! in; no DMA is allocated at bind time (lazy allocation only).

use super::platform::narf_bus::{
    BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, MmioRegion, PcieAddr,
};
use super::platform::narf_capabilities::{Cap, Write};
use super::platform::{self, narf_console, Transport};
use super::regs::{ALL_DEV_IDS, REALTEK_VENDOR};

/// KABI exports this binding calls.
mod ffi {
    unsafe extern "C" {
        pub fn narf_register_pci_driver(
            name: *const u8,
            len: usize,
            vendor: u16,
            device: u16,
            probe: usize,
        ) -> i32;
        pub fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32;
        pub fn narf_pci_prepare_probe(dev: u64) -> i32;
        pub fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;
    }
}

/// The name the PCI registry records for the module's matches (unchanged
/// from the registration-only probe this replaces, so unload removes
/// exactly the matches load added).
const NAME: &[u8] = b"rtw88-module";
/// Linux `rtw_pci_io_mapping`: BAR2 on every supported rtw88 chip.
const CONTROL_BAR: u8 = 2;
/// `pci.rs::register_window_min` for the three ids: firmware LTE
/// coexistence indirect data at 0x1708 is a dword, so BAR2 must cover
/// 0x170c before baseline power/EFUSE may touch it.
const REGISTER_WINDOW_MIN: u64 = 0x170c;
const EBUSY: i32 = -16;
const ENODEV: i32 = -19;
const ENOSYS: i32 = -38;

/// Register every rtw88 PCI id; the kernel calls [`probe_c`] on a match.
/// The rtw89 ids stay registration-only in `module_probe.rs`.
pub(super) fn register() {
    for &device in ALL_DEV_IDS {
        // SAFETY: `NAME` is 'static; `probe_c` is a valid extern "C" fn;
        // the loader unregisters every match before unmapping this image.
        unsafe {
            ffi::narf_register_pci_driver(
                NAME.as_ptr(),
                NAME.len(),
                REALTEK_VENDOR,
                device,
                probe_c as usize,
            );
        }
    }
}

/// Probe thunk the kernel's PCI match calls (task context, module domain).
///
/// Refuses until the PCI owner compiles in the module (see the module
/// docs): identity is validated so a foreign or stale token is `-ENODEV`
/// and a second function is `-EBUSY`, but nothing is bound, parked,
/// mapped or allocated for a function this build cannot drive.
extern "C" fn probe_c(dev: u64, _reserved: u64) -> i32 {
    if platform::device() != 0 {
        return EBUSY;
    }
    match identity(dev) {
        Some(device) => {
            narf_console::klog!(
                "  rtw88.ko: {:04x}:{:04x} at {:?}: PCI datapath not yet in the module, refusing\n",
                device.id.vendor,
                device.id.device,
                device.addr
            );
            ENOSYS
        }
        None => ENODEV,
    }
}

/// The function's identity (`narf_pci_identity`'s 16-byte record) as the
/// built-in `BusDevice` shape, or `None` for a token with no live PCI
/// context or an id this driver does not claim.
fn identity(dev: u64) -> Option<BusDevice> {
    let mut record = [0u8; 16];
    // SAFETY: `record` names 16 writable bytes.
    if unsafe { ffi::narf_pci_identity(dev, record.as_mut_ptr(), record.len()) } != 0 {
        return None;
    }
    decode_identity(&record)
}

/// Decode the identity record (offsets per
/// `narf_bus::driver_match::module_pci_identity`).
fn decode_identity(record: &[u8; 16]) -> Option<BusDevice> {
    let u16_at = |i: usize| u16::from_le_bytes([record[i], record[i + 1]]);
    let (vendor, device) = (u16_at(0), u16_at(2));
    if vendor != REALTEK_VENDOR || !ALL_DEV_IDS.contains(&device) {
        return None;
    }
    let devfn = record[15];
    let addr = PcieAddr::new(u16_at(12), record[14], devfn >> 3, devfn & 7);
    Some(BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor,
            device,
            // Revision + class share config dword 0x08; `DeviceId` keeps
            // the class triple (prog-if, subclass, base class).
            class: u32::from(record[9]) | u32::from(record[10]) << 8 | u32::from(record[11]) << 16,
            subsystem_vendor: u16_at(4),
            subsystem_id: u16_at(6),
        },
        kind: BusKind::Pcie { addr, cfg_phys: 0 },
    })
}

/// Why the platform bring-up stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProbeError {
    /// A function is already bound, or the token is not an rtw88 function.
    Busy,
    /// `narf_pci_prepare_probe` or the command policy failed.
    PciAccess,
    /// BAR2 could not be mapped, or is too small for the register window.
    RegisterBar,
}

/// A bound PCI function at the point the built-in `bring_up` takes over:
/// identity, generation-stamped capability and the BAR2 register window
/// with memory decode on and bus mastering parked. No DMA exists yet.
#[allow(dead_code)] // consumed by the PCI-owner slice; see the module docs
pub(super) struct Platform {
    pub(super) device: BusDevice,
    pub(super) cap: Cap<BusDeviceCap, Write>,
    pub(super) registers: MmioRegion,
    pub(super) generation: u64,
}

/// Steps 2–5 of the module docs. On failure the binding is released and
/// the kernel's device-context teardown releases the BAR; the function is
/// left parked (mastering off), never mastering into freed memory.
#[allow(dead_code)] // called by the PCI-owner slice; see the module docs
pub(super) fn bring_up_platform(dev: u64) -> Result<Platform, ProbeError> {
    let device = identity(dev).ok_or(ProbeError::Busy)?;
    let generation = platform::bind_device(dev, Transport::Pci).ok_or(ProbeError::Busy)?;
    platform::narf_bus::record_bound_pci(generation, device);
    let cap = Cap::<BusDeviceCap, Write>::token(generation);
    let result = bring_up_bound(dev, &device, &cap);
    match result {
        Ok(registers) => Ok(Platform {
            device,
            cap,
            registers,
            generation,
        }),
        Err(error) => {
            platform::narf_bus::clear_bound_pci(generation);
            platform::unbind_device(dev, generation);
            Err(error)
        }
    }
}

#[allow(dead_code)] // see `bring_up_platform`
fn bring_up_bound(
    dev: u64,
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
) -> Result<MmioRegion, ProbeError> {
    // Rings and firmware-owned memory are exposed from preparation on; a
    // teardown that cannot prove the device stopped must not free them.
    // SAFETY: argument-only call on our probe token.
    if unsafe { ffi::narf_dma_retain_on_teardown(dev, 1) } != 0 {
        return Err(ProbeError::PciAccess);
    }
    // SAFETY: argument-only call on our probe token.
    if unsafe { ffi::narf_pci_prepare_probe(dev) } != 0 {
        return Err(ProbeError::PciAccess);
    }
    // The shared parked-DMA policy: decode and mastering verified off for
    // the BAR sizing cycle, memory decode on afterwards, mastering off.
    let registers = super::pci_park::map_bar_control(device, cap, CONTROL_BAR)
        .map_err(|_| ProbeError::RegisterBar)?;
    if registers.len < REGISTER_WINDOW_MIN {
        return Err(ProbeError::RegisterBar);
    }
    Ok(registers)
}

/// Release a platform binding (the owner slice's remove/unload path):
/// forget the recorded identity and unbind the exact generation, so
/// every region, buffer and capability stamped with it fails closed
/// from here on. DMA retention is *not* lifted here: only the owner's
/// DMA-stop proof may clear it.
#[allow(dead_code)] // called by the PCI-owner slice; see the module docs
pub(super) fn release(platform: &Platform) {
    platform::narf_bus::clear_bound_pci(platform.generation);
    platform::unbind_device(platform::device(), platform.generation);
}
