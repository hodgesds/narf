// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BAR decode + size detection + MMIO mapping.
//!
//! Spec: `bus/specification/spec.md` §5 — Stage-3 lands the read-side of
//! BAR sizing so a driver can ask "where in physical memory does BAR N
//! live and how big is it" without owning a config-space accessor of
//! its own. The MSI-X table programmer (msix.rs) uses this to find the
//! BAR named by `MsixTable::bir()`.
//!
//! `map_bar` is NARF's `pci_iomap`: it `ioremap`s the BAR window into a
//! kernel VA (`MmioRegion.virt`) and the accessors deref that — so BARs
//! above the boot identity map (64-bit BARs a large-`phys-bits` host
//! parks far above 4 GiB) are reachable, matching Linux, which never
//! dereferences `pci_resource_start` directly.
//!
//! BAR sizing is the standard PCI ritual:
//!   1. Read original BAR value (preserve type/prefetch bits).
//!   2. Write 0xFFFF_FFFF.
//!   3. Read back. Mask off the type/prefetch bits.
//!   4. Invert + add 1 → size.
//!   5. Restore original value.
//!
//! Naked u32 BARs span 4 GiB. 64-bit MMIO BARs use two adjacent BAR
//! slots (low + high u32); we sniff bit 2 of the type field to detect
//! that case and read the upper word too.

use core::sync::atomic::Ordering;

use narf_memory::iomem::{self, HolderName, Reservation, ReserveError};
use narf_memory::ioremap::MmioAttrs;
use narf_memory::ioremap_cap::{MmioClaimError, MmioWindow};
use narf_memory::PhysAddr;

use crate::device::{BusDevice, BusKind};

/// Type-decode of a single BAR slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BarKind {
    /// 32-bit MMIO BAR. `phys` < 4 GiB by construction.
    Mmio32 { prefetchable: bool },
    /// 64-bit MMIO BAR. `phys` may be above 4 GiB. Consumes two
    /// adjacent BAR slots in the type-0 header.
    Mmio64 { prefetchable: bool },
    /// I/O-port BAR. x86_64 only; aarch64 has no I/O-port space, so
    /// drivers must ignore these (or platform code must trap them).
    Io,
}

/// One decoded BAR.
#[derive(Copy, Clone, Debug)]
pub struct Bar {
    /// Slot index in the type-0 header (0..6). For a 64-bit BAR this
    /// names the *low* slot — the high slot is `idx + 1`.
    pub idx: u8,
    pub kind: BarKind,
    /// Physical base. Zero means the BAR is unprogrammed (e.g. firmware
    /// hasn't assigned a window) — drivers should treat that as "absent."
    pub phys: PhysAddr,
    /// Size in bytes, derived from the size-detection write-read-restore
    /// cycle. Zero means the BAR is unimplemented (write of 0xFFFF_FFFF
    /// reads back as zero).
    pub size: u64,
}

/// BAR-decode error surface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BarError {
    /// Caller asked for a BAR index >= 6, or for the high half of a
    /// 64-bit BAR (slot 1 / 3 / 5 of a pair).
    OutOfRange,
    /// Caller asked for a BAR on a non-PCIe device (virtio-mmio
    /// transports use their own fixed register layout, not BARs).
    NotPcie,
    /// BAR is unimplemented or unprogrammed (size == 0).
    Unimplemented,
    /// Kernel mapping failed, including a conflicting memory attribute.
    MappingFailed,
    /// Another driver holds part of the window (`-EBUSY` of
    /// `devm_request_mem_region`): the one named here.
    Busy(HolderName),
    /// Command decoding could not be disabled/restored, or a BAR did not
    /// restore. A failed BAR restoration leaves decoding disabled.
    ConfigFailed,
}

/// Type-0 PCIe configuration-space layout, BAR window.
const BAR0_OFFSET: u64 = 0x10;
/// Six BAR slots (0x10..0x28).
pub const NUM_BARS: u8 = 6;

/// Bit 0 of a BAR: 0 = MMIO, 1 = I/O.
const BAR_TYPE_IO: u32 = 1 << 0;
/// Bits 1..2 of an MMIO BAR: 00 = 32-bit, 10 = 64-bit.
const BAR_MMIO_64BIT: u32 = 0b10 << 1;
/// Bit 3: prefetchable.
const BAR_MMIO_PREFETCH: u32 = 1 << 3;

/// MMIO BAR address mask (clears the low 4 type/prefetch bits).
const BAR_MMIO_ADDR_MASK_32: u32 = 0xFFFF_FFF0;
/// I/O BAR address mask (clears the low 2 reserved bits).
const BAR_IO_ADDR_MASK: u32 = 0xFFFF_FFFC;

#[path = "bar_tests.rs"]
mod tests;

#[path = "bar_probe_tests.rs"]
mod probe_tests;

#[cfg(feature = "test-ram-bars")]
#[path = "bar_fixture.rs"]
mod fixture;
#[cfg(feature = "test-ram-bars")]
pub use fixture::{__test_ram_bars, TestRamBars};

trait Config {
    fn read16(&mut self, offset: u64) -> u16;
    fn write16(&mut self, offset: u64, value: u16);
    fn read32(&mut self, offset: u64) -> u32;
    fn write32(&mut self, offset: u64, value: u32);
}

#[derive(Debug)]
struct EcamConfig(PhysAddr);
impl Config for EcamConfig {
    fn read16(&mut self, offset: u64) -> u16 {
        // SAFETY: constructed only by read_bar under its exclusive window
        // contract. All offsets are bounded, naturally aligned PCI fields.
        unsafe {
            crate::ecam::ptr_for(self.0, offset)
                .map_or(u16::MAX, |p| narf_arch::mmio::read16(p as u64))
        }
    }
    fn write16(&mut self, offset: u64, value: u16) {
        // SAFETY: same window. A word write never writes RW1C PCI Status.
        unsafe {
            if let Some(p) = crate::ecam::ptr_for(self.0, offset) {
                narf_arch::mmio::write16(p as u64, value);
            }
        }
    }
    fn read32(&mut self, offset: u64) -> u32 {
        // SAFETY: same mapped, exclusively owned configuration window.
        unsafe { cfg_read32(self.0, offset) }
    }
    fn write32(&mut self, offset: u64, value: u32) {
        // SAFETY: same window; this path writes BAR dwords only.
        unsafe { cfg_write32(self.0, offset, value) }
    }
}

/// Read BAR `idx` of `device` and return the decoded slot.
///
/// # Safety
/// `device.kind` must be PCIe and the function must own its cfg window
/// exclusively for the duration of this call (size detection writes to
/// the BAR briefly and restores it). All BAR users, including IRQ handlers,
/// must be quiesced while I/O and memory decoding are disabled.
pub unsafe fn read_bar(device: &BusDevice, idx: u8) -> Result<Bar, BarError> {
    if idx >= NUM_BARS {
        return Err(BarError::OutOfRange);
    }
    let cfg_phys = match device.kind {
        BusKind::Pcie { cfg_phys, .. } => cfg_phys,
        _ => return Err(BarError::NotPcie),
    };
    let mut bar = read_bar_with(&mut EcamConfig(cfg_phys), idx);
    // A BAR value is a PCI bus address; `Bar::phys` is the CPU
    // address drivers map. They differ inside a translated host
    // window (BCM2711 outbound). VMD children decode through their
    // bridge aperture instead and are never pool-translated.
    if let Ok(b) = &mut bar {
        if !matches!(b.kind, BarKind::Io) && crate::vmd_domain::domain_for_device(device).is_none()
        {
            b.phys = PhysAddr::new(pool_cpu_addr(b.phys.raw()));
        }
        crate::pci_resources::note_sized_bar(device.addr, idx, b.phys.raw(), b.size);
    }
    bar
}

fn read_bar_with(io: &mut impl Config, idx: u8) -> Result<Bar, BarError> {
    if idx >= NUM_BARS {
        return Err(BarError::OutOfRange);
    }
    // A 64-bit BAR consumes its following slot. Reject high halves before
    // any configuration mutation, rather than interpreting them as BARs.
    let mut slot = 0;
    while slot < idx {
        let low = io.read32(BAR0_OFFSET + u64::from(slot) * 4);
        if low & BAR_TYPE_IO == 0 && low & 0b110 == BAR_MMIO_64BIT {
            if slot + 1 == idx {
                return Err(BarError::OutOfRange);
            }
            slot += 2;
        } else {
            slot += 1;
        }
    }
    let off = BAR0_OFFSET + u64::from(idx) * 4;
    let original = io.read32(off);
    if original & BAR_TYPE_IO == 0 && original & 0b110 == BAR_MMIO_64BIT && idx + 1 >= NUM_BARS {
        return Err(BarError::OutOfRange);
    }
    let command_offset = crate::pci::COMMAND_OFFSET;
    let decode = crate::pci::cmd::IO_SPACE | crate::pci::cmd::MEM_SPACE;
    let command = io.read16(command_offset);
    if command & decode != 0 {
        io.write16(command_offset, command & !decode);
    }
    // Flush the configuration write and refuse sizing if decode stays on.
    if io.read16(command_offset) & decode != 0 {
        io.write16(command_offset, command);
        return Err(BarError::ConfigFailed);
    }
    let result = size_bar(io, idx, original);
    if matches!(result, Err(BarError::ConfigFailed)) {
        // A BAR may still contain its probe value. Do not map that address
        // by re-enabling decoding; the caller must recover the function.
        return result;
    }
    if command & decode != 0 {
        io.write16(command_offset, command);
    }
    if io.read16(command_offset) != command {
        return Err(BarError::ConfigFailed);
    }
    result
}

fn probe_mask(io: &mut impl Config, off: u64, original: u32) -> Result<u32, BarError> {
    io.write32(off, u32::MAX);
    let mask = io.read32(off);
    io.write32(off, original);
    if io.read32(off) != original {
        return Err(BarError::ConfigFailed);
    }
    Ok(mask)
}

fn size_bar(io: &mut impl Config, idx: u8, original: u32) -> Result<Bar, BarError> {
    let off = BAR0_OFFSET + (idx as u64) * 4;

    // I/O-port BAR? Bit 0 set.
    if original & BAR_TYPE_IO != 0 {
        let size_low = probe_mask(io, off, original)?;
        let masked = size_low & BAR_IO_ADDR_MASK;
        let size = if masked == 0 {
            0
        } else {
            ((!masked) as u64).wrapping_add(1) & 0xFFFF
        };
        if size == 0 {
            return Err(BarError::Unimplemented);
        }
        return Ok(Bar {
            idx,
            kind: BarKind::Io,
            phys: PhysAddr::new((original & BAR_IO_ADDR_MASK) as u64),
            size,
        });
    }

    // MMIO BAR. Bits 1..2 = 10 ⇒ 64-bit (consumes the next slot too).
    let is_64 = (original & 0b110) == BAR_MMIO_64BIT;
    let prefetchable = (original & BAR_MMIO_PREFETCH) != 0;

    let size_low = probe_mask(io, off, original)?;

    if is_64 {
        let off_hi = off + 4;
        let original_hi = io.read32(off_hi);
        let size_hi = probe_mask(io, off_hi, original_hi)?;
        let phys = ((original_hi as u64) << 32) | ((original & BAR_MMIO_ADDR_MASK_32) as u64);
        let size_combined = ((size_hi as u64) << 32) | ((size_low & BAR_MMIO_ADDR_MASK_32) as u64);
        if size_combined == 0 {
            return Err(BarError::Unimplemented);
        }
        let size = (!size_combined).wrapping_add(1);
        return Ok(Bar {
            idx,
            kind: BarKind::Mmio64 { prefetchable },
            phys: PhysAddr::new(phys),
            size,
        });
    }

    // 32-bit MMIO.
    let masked = size_low & BAR_MMIO_ADDR_MASK_32;
    if masked == 0 {
        return Err(BarError::Unimplemented);
    }
    let size = ((!masked) as u64).wrapping_add(1) & 0xFFFF_FFFF;
    Ok(Bar {
        idx,
        kind: BarKind::Mmio32 { prefetchable },
        phys: PhysAddr::new((original & BAR_MMIO_ADDR_MASK_32) as u64),
        size,
    })
}

/// Map a device's BAR for MMIO access.
///
/// This is NARF's `pci_iomap` (`drivers/pci/iomap.c`): the BAR's
/// physical window is `ioremap`'d into a fresh kernel VA and the
/// returned `MmioRegion.virt` is what the accessors dereference. That
/// makes BARs the boot identity map doesn't cover — 64-bit BARs a
/// large-`phys-bits` host (e.g. KVM `-cpu host`) places far above
/// 4 GiB — reachable, exactly as Linux never derefs `pci_resource_start`
/// directly but always maps it first. Uncached (`Device`) for control
/// BARs; write-combining for prefetchable windows (framebuffers/ROMs).
///
/// An unprogrammed BAR is refused. Mapping failures return `MappingFailed`;
/// a physical-address fallback cannot preserve the requested memory type.
///
/// # Safety
/// See `read_bar`: `device` must be PCIe and the caller must hold
/// exclusive access to the function's cfg window.
pub unsafe fn map_bar(device: &BusDevice, idx: u8) -> Result<MmioRegion, BarError> {
    // SAFETY: forwarded.
    let bar = unsafe { read_bar(device, idx)? };
    check_vmd_aperture(device, &bar)?;
    let attrs = match bar.kind {
        BarKind::Mmio32 { prefetchable: true } | BarKind::Mmio64 { prefetchable: true } => {
            MmioAttrs::WriteCombining
        }
        _ => MmioAttrs::Device,
    };
    // SAFETY: the caller owns this decoded BAR and its config space.
    unsafe { map_decoded_bar(device, bar, attrs) }
}

/// Map a BAR containing control registers with Device attributes.
///
/// The prefetchable bit does not authorize merging VirtIO configuration,
/// notification, ISR or MSI-X table accesses. Owners of such registers use
/// this entry point from their first mapping, including every later MSI-X
/// access to the same BAR. Identical mappings reuse the typed ioremap VA;
/// a conflicting prior mapping still returns `MappingFailed`.
///
/// # Safety
/// Same device/config-space ownership contract as [`map_bar`].
pub unsafe fn map_bar_control(device: &BusDevice, idx: u8) -> Result<MmioRegion, BarError> {
    // SAFETY: forwarded device/config-space ownership.
    let bar = unsafe { read_bar(device, idx)? };
    check_vmd_aperture(device, &bar)?;
    // SAFETY: this decoded BAR belongs to the caller's device.
    unsafe { map_decoded_bar(device, bar, MmioAttrs::Device) }
}

/// VMD aperture gate (issue #933 item 3): a child behind a VMD
/// bridge may only decode inside the bridge's MEMBAR windows. A
/// decoded BAR pointing anywhere else — e.g. a stale host-domain
/// address firmware left behind in a non-VMD configuration — is
/// refused as `Unimplemented` rather than mapped, because on the
/// real bus it would never route through the bridge. Devices not
/// on a registered VMD segment pass unconditionally.
fn check_vmd_aperture(device: &BusDevice, bar: &Bar) -> Result<(), BarError> {
    if bar.phys.raw() == 0 {
        // Unprogrammed — `map_decoded_bar` refuses it below.
        return Ok(());
    }
    if let Some(domain) = crate::vmd_domain::domain_for_device(device) {
        if crate::vmd_domain::membar_window_of(domain.segment, bar.phys.raw(), bar.size).is_none() {
            return Err(BarError::Unimplemented);
        }
        // A BAR in use is a range later allocations must route
        // around (issue #933 item 3).
        crate::vmd_domain::note_occupied(domain.segment, bar.phys.raw(), bar.size);
    }
    Ok(())
}

/// Install one typed mapping for a decoded, exclusively owned device BAR.
unsafe fn map_decoded_bar(
    device: &BusDevice,
    bar: Bar,
    attrs: MmioAttrs,
) -> Result<MmioRegion, BarError> {
    if matches!(bar.kind, BarKind::Io) {
        // I/O-port BARs aren't MMIO: they are `ports::map_io_bar`'s.
        return Err(BarError::NotPcie);
    }

    let phys = bar.phys.raw();
    if phys == 0 || bar.size == 0 {
        return Err(BarError::Unimplemented);
    }
    #[cfg(feature = "test-ram-bars")]
    if let Some(region) = fixture::region(&bar) {
        return Ok(region);
    }
    // The BAR is this function's (`pci_request_region`): no driver of a
    // described window has registers inside it, and none gets them now.
    if let BusKind::Pcie { addr, .. } = device.kind {
        iomem::note_bar(
            bar_owner(addr),
            bar.idx,
            phys,
            bar.size,
            &crate::pci_cfg::pci_name(addr),
        )
        .map_err(|error| reserve_error(phys, bar.size, &crate::pci_cfg::pci_name(addr), error))?;
    }
    // Capability-scoped mapping (#4016): claim the BAR window first,
    // which refuses a BAR decoding over System RAM: a firmware/
    // device-derived address must not become a writable RAM alias. A BAR
    // base is naturally aligned to its size (>= 16 bytes) but not
    // necessarily to a page; the mapping rounds out to whole pages and
    // `va()` gives the first byte.
    // SAFETY: `device` ownership is the caller's contract (see fn safety).
    let window = unsafe { narf_memory::ioremap_cap::claim_device_window(phys, bar.size) };
    // SAFETY: as above.
    unsafe { map_window(window, bar.kind, attrs) }
}

/// The key of a function's BARs in the table of held ranges.
pub(crate) fn bar_owner(addr: crate::PcieAddr) -> u64 {
    (u64::from(addr.segment) << 16)
        | (u64::from(addr.bus) << 8)
        | (u64::from(addr.device) << 3)
        | u64::from(addr.function)
}

/// The function at `addr` left the bus, and its BARs with it.
pub(crate) fn forget_bars(addr: crate::BusAddr) {
    if let crate::BusAddr::Pcie(addr) = addr {
        iomem::forget_bars(bar_owner(addr));
        narf_memory::ioport::forget_bars(bar_owner(addr));
    }
}

/// The error of a refused reservation. A conflict is printed as well
/// (`can't request region for resource`), because the probe above usually
/// passes on only that the device is bad.
fn reserve_error(phys: u64, len: u64, name: &str, error: ReserveError) -> BarError {
    match error {
        ReserveError::BadRange => BarError::Unimplemented,
        ReserveError::Busy(holder) => {
            let last = phys.saturating_add(len - 1);
            crate::driver_match::claim_refused(
                name,
                format_args!("[mem {phys:#010x}-{last:#010x}]"),
                holder,
            );
            BarError::Busy(holder)
        }
        ReserveError::NoMemory => BarError::MappingFailed,
    }
}

fn reserve(phys: u64, len: u64, holder: &str) -> Result<Reservation, BarError> {
    iomem::reserve(phys, len, holder).map_err(|error| reserve_error(phys, len, holder, error))
}

/// A register window that one driver holds, and its mapping.
///
/// While the claim lives, no other driver gets any byte of the range
/// (`devm_ioremap_resource`). A probe that fails lets it drop, and the
/// range is free for the next driver or the next attempt. A driver that has
/// bound its device keeps the claim with the device, or calls
/// [`MmioClaim::keep`] when it never unbinds. The mapping itself stays in the
/// cache of `ioremap` either way, so a region read from a claim that dropped
/// still points at the registers, but they are no longer this driver's to
/// use.
#[derive(Debug)]
#[must_use = "dropping the claim gives the register window back"]
pub struct MmioClaim {
    region: MmioRegion,
    reservation: Reservation,
}

impl MmioClaim {
    /// The mapped window, for as long as the claim is held.
    pub fn region(&self) -> MmioRegion {
        self.region
    }

    /// Hold the window until the kernel stops.
    pub fn keep(self) -> MmioRegion {
        self.reservation.keep();
        self.region
    }
}

/// Claim a register window firmware describes — a devicetree `reg`, an
/// ACPI `_CRS` memory range, a chipset base read from configuration
/// space — and map it as Device memory: the platform-device counterpart
/// of [`map_bar_control`] (Linux `devm_platform_ioremap_resource`).
/// `holder` names the device, for the driver that comes second and for
/// `/proc/iomem`.
///
/// The address in the description is physical, and the kernel maps no
/// MMIO at its physical address, so a driver keeps the returned region
/// and never the address. Like a BAR, the window is refused when it is
/// empty, wraps, or covers System RAM: firmware naming RAM as a device
/// must not hand a driver a writable alias of it. It is refused as
/// [`BarError::Busy`] when another driver holds part of it.
///
/// # Safety
/// The caller must own the device `phys..phys + len` belongs to, for as
/// long as it uses the region. The mapping is cache-owned and persists.
pub unsafe fn claim_mmio(phys: u64, len: u64, holder: &str) -> Result<MmioClaim, BarError> {
    let reservation = reserve(phys, len, holder)?;
    // SAFETY: forwarded ownership of the described device window.
    let region = unsafe { map_mmio_shared(phys, len) }?;
    Ok(MmioClaim {
        region,
        reservation,
    })
}

/// Map registers that are part of a range somebody else holds, or that
/// several drivers use, without reserving them (Linux `devm_ioremap`). It
/// refuses the same addresses as [`claim_mmio`], but neither asks who holds
/// the range nor keeps anybody out.
///
/// This is for a window that more than one driver has to reach: registers in
/// a function's own BAR, a mailbox that two drivers of one chipset share, a
/// block of which each driver uses its own registers. Say at the call which
/// of these it is.
///
/// # Safety
/// As [`claim_mmio`], except that others may use the range. The caller must
/// touch only registers that are its own, or that it and the others may use
/// at the same time.
pub unsafe fn map_mmio_shared(phys: u64, len: u64) -> Result<MmioRegion, BarError> {
    // SAFETY: ownership of the window is the caller's contract; the claim
    // itself checks what the range is.
    let window = unsafe { narf_memory::ioremap_cap::claim_device_window(phys, len) };
    // SAFETY: as above.
    unsafe { map_window(window, DESCRIBED, MmioAttrs::Device) }
}

/// [`claim_mmio`] for a window that may lie in memory the firmware kept back,
/// such as the shared memory of a PCC channel or the control area of a
/// firmware TPM: ACPI memory is accepted, and memory the kernel uses is
/// refused ([`narf_memory::ioremap_cap::claim_firmware_window`]).
///
/// # Safety
/// As [`claim_mmio`].
pub unsafe fn claim_firmware(phys: u64, len: u64, holder: &str) -> Result<MmioClaim, BarError> {
    let reservation = reserve(phys, len, holder)?;
    // SAFETY: forwarded.
    let region = unsafe { map_firmware_shared(phys, len) }?;
    Ok(MmioClaim {
        region,
        reservation,
    })
}

/// [`map_mmio_shared`] for a window that may lie in memory the firmware kept
/// back (Linux `acpi_os_ioremap`).
///
/// # Safety
/// As [`map_mmio_shared`].
pub unsafe fn map_firmware_shared(phys: u64, len: u64) -> Result<MmioRegion, BarError> {
    // SAFETY: as for `map_mmio_shared`.
    let window = unsafe { narf_memory::ioremap_cap::claim_firmware_window(phys, len) };
    // SAFETY: as above.
    unsafe { map_window(window, DESCRIBED, MmioAttrs::Device) }
}

/// The kind of a window that is described and not decoded by a BAR.
const DESCRIBED: BarKind = BarKind::Mmio64 {
    prefetchable: false,
};

/// The one place a device-described physical range becomes a region.
///
/// # Safety
/// The caller must own the window, or share it as [`map_mmio_shared`] says.
unsafe fn map_window(
    window: Result<MmioWindow, MmioClaimError>,
    kind: BarKind,
    attrs: MmioAttrs,
) -> Result<MmioRegion, BarError> {
    let window = window.map_err(|error| match error {
        MmioClaimError::BadLen => BarError::Unimplemented,
        MmioClaimError::SystemRam => BarError::MappingFailed,
    })?;
    // SAFETY: the claim that made `window` checked what the range is, and
    // whose it is is the caller's contract.
    let mapping = unsafe { narf_memory::ioremap::ioremap_window(&window, attrs) }
        .map_err(|_| BarError::MappingFailed)?;
    Ok(MmioRegion {
        phys: PhysAddr::new(window.phys()),
        virt: mapping.va(),
        len: window.len(),
        kind,
    })
}

/// A mapped MMIO region. `virt` is the kernel virtual address the
/// device window is reachable at: the `ioremap` address `map_bar` or
/// [`claim_mmio`] gave it (the Linux `pci_iomap` /
/// `devm_platform_ioremap_resource` model). The kernel does not map
/// MMIO at its physical address, so `virt` is never `phys`. All MMIO
/// reads/writes go through this handle's `read32` / `write32` helpers
/// (which deref `virt`) and do the volatile + barrier dance. `phys`
/// is retained for callers that record or re-derive the BAR base.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MmioRegion {
    pub phys: PhysAddr,
    /// Dereferenceable kernel VA for MMIO access.
    pub virt: u64,
    pub len: u64,
    pub kind: BarKind,
}

impl MmioRegion {
    /// A region a test backs with its own memory: `va` is the address of
    /// a live, writable buffer of `len` bytes. Hardware is never reached
    /// this way — [`map_bar`] and [`claim_mmio`] are the only sources of
    /// a region over a device.
    #[doc(hidden)]
    pub const fn over_memory(va: u64, len: u64) -> Self {
        Self {
            phys: PhysAddr::new(va),
            virt: va,
            len,
            kind: BarKind::Mmio64 {
                prefetchable: false,
            },
        }
    }

    /// Whether `[offset, offset + width)` lies inside the region.
    #[inline]
    pub fn contains(&self, offset: u64, width: u64) -> bool {
        offset.checked_add(width).is_some_and(|end| end <= self.len)
    }

    /// A bounds-checked sub-region (e.g. one function's window inside
    /// a BAR), or `None` if it escapes this region. The sub-region's
    /// accessors enforce the narrower bound.
    pub fn subregion(&self, offset: u64, len: u64) -> Option<MmioRegion> {
        if len == 0 || !self.contains(offset, len) {
            return None;
        }
        Some(MmioRegion {
            phys: PhysAddr::new(self.phys.raw() + offset),
            virt: self.virt + offset,
            len,
            kind: self.kind,
        })
    }

    /// Checked 32-bit read: `None` outside the region instead of
    /// touching a neighbouring device window.
    ///
    /// # Safety
    /// The device must tolerate a register read at `offset`.
    #[inline]
    pub unsafe fn try_read32(&self, offset: u64) -> Option<u32> {
        if !self.contains(offset, 4) {
            return None;
        }
        // SAFETY: bounds checked above; device tolerance is the caller's.
        Some(unsafe { self.read32(offset) })
    }

    /// Checked 32-bit write: `false` (and no access) outside the region.
    ///
    /// # Safety
    /// The caller owns the device exclusively.
    #[inline]
    pub unsafe fn try_write32(&self, offset: u64, value: u32) -> bool {
        if !self.contains(offset, 4) {
            return false;
        }
        // SAFETY: bounds checked above; ownership is the caller's.
        unsafe { self.write32(offset, value) };
        true
    }

    #[inline]
    fn check(&self, offset: u64, width: u64) {
        assert!(
            self.contains(offset, width),
            "MmioRegion access at {offset:#x}+{width} escapes region len {:#x}",
            self.len
        );
    }

    /// Read an 8-bit MMIO byte at `offset`.
    ///
    /// # Safety
    /// `offset + 1 <= self.len` and the device behind the BAR must
    /// tolerate the read at this offset.
    #[inline]
    pub unsafe fn read8(&self, offset: u64) -> u8 {
        self.check(offset, 1);
        // SAFETY: caller-asserted in-range; arch::mmio supplies the
        // volatile + arch-correct barrier.
        // SAFETY: Valid memory or trusted environment
        unsafe { narf_arch::mmio::read8(self.virt + offset) }
    }

    /// Write an 8-bit MMIO byte at `offset`.
    ///
    /// # Safety
    /// `offset + 1 <= self.len`; caller owns the device exclusively.
    #[inline]
    pub unsafe fn write8(&self, offset: u64, value: u8) {
        self.check(offset, 1);
        // SAFETY: caller-asserted in-range.
        unsafe {
            narf_arch::mmio::write8(self.virt + offset, value);
        }
    }

    /// Read a naturally-aligned 16-bit MMIO word at `offset`.
    ///
    /// # Safety
    /// `offset + 2 <= self.len`, `offset` 2-byte aligned, and the
    /// device behind the BAR must tolerate the read at this offset.
    #[inline]
    pub unsafe fn read16(&self, offset: u64) -> u16 {
        self.check(offset, 2);
        // SAFETY: caller-asserted in-range, naturally-aligned;
        // arch::mmio supplies the volatile + arch-correct barrier.
        // SAFETY: Valid memory or trusted environment
        unsafe { narf_arch::mmio::read16(self.virt + offset) }
    }

    /// Write a naturally-aligned 16-bit MMIO word at `offset`.
    ///
    /// # Safety
    /// `offset + 2 <= self.len`, `offset` 2-byte aligned; caller owns
    /// the device exclusively.
    #[inline]
    pub unsafe fn write16(&self, offset: u64, value: u16) {
        self.check(offset, 2);
        // SAFETY: caller-asserted in-range, naturally-aligned.
        unsafe {
            narf_arch::mmio::write16(self.virt + offset, value);
        }
    }

    /// Read a naturally-aligned 32-bit MMIO word at `offset`.
    ///
    /// # Safety
    /// `offset + 4 <= self.len` and the device behind the BAR must
    /// tolerate a register read at this offset (no read-side effect
    /// the caller doesn't want).
    #[inline]
    pub unsafe fn read32(&self, offset: u64) -> u32 {
        self.check(offset, 4);
        // SAFETY: caller-asserted in-range, naturally-aligned.
        unsafe { narf_arch::mmio::read32(self.virt + offset) }
    }

    /// Write a naturally-aligned 32-bit MMIO word at `offset`.
    ///
    /// # Safety
    /// `offset + 4 <= self.len`; caller owns the device exclusively.
    #[inline]
    pub unsafe fn write32(&self, offset: u64, value: u32) {
        self.check(offset, 4);
        // SAFETY: caller-asserted in-range, naturally-aligned.
        unsafe {
            narf_arch::mmio::write32(self.virt + offset, value);
        }
    }

    /// Read a naturally-aligned 64-bit MMIO quadword at `offset`, as one
    /// access.
    ///
    /// # Safety
    /// `offset + 8 <= self.len`, `offset` 8-byte aligned, and the device must
    /// tolerate a register read here.
    #[inline]
    pub unsafe fn read64(&self, offset: u64) -> u64 {
        self.check(offset, 8);
        // SAFETY: caller-asserted in-range, naturally-aligned.
        unsafe { narf_arch::mmio::read64(self.virt + offset) }
    }

    /// Write a naturally-aligned 64-bit MMIO quadword at `offset`, as one
    /// access — for registers the device latches whole, where two 32-bit
    /// stores would let it see a half-updated value.
    ///
    /// # Safety
    /// `offset + 8 <= self.len`, `offset` 8-byte aligned; caller owns the
    /// device exclusively.
    #[inline]
    pub unsafe fn write64(&self, offset: u64, value: u64) {
        self.check(offset, 8);
        // SAFETY: caller-asserted in-range, naturally-aligned.
        unsafe {
            narf_arch::mmio::write64(self.virt + offset, value);
        }
    }
}

// ── helpers ─────────────────────────────────────────────────────────

#[inline]
unsafe fn cfg_read32(cfg: PhysAddr, off: u64) -> u32 {
    // SAFETY: caller asserts the slot is readable; reached through the
    // segment's ECAM window rather than a raw physical address.
    unsafe {
        match crate::ecam::ptr_for(cfg, off) {
            Some(p) => narf_arch::mmio::read32(p as u64),
            None => u32::MAX,
        }
    }
}

#[inline]
unsafe fn cfg_write32(cfg: PhysAddr, off: u64, value: u32) {
    // SAFETY: caller asserts the slot is writable; reached through the
    // segment's ECAM window rather than a raw physical address.
    unsafe {
        if let Some(p) = crate::ecam::ptr_for(cfg, off) {
            narf_arch::mmio::write32(p as u64, value);
        }
    }
}

// ── BAR self-assignment ─────────────────────────────────────────────
//
// Substitute for the firmware-side BAR allocation that UEFI / EDK2
// would normally have done before kernel boot. NARF is launched
// directly via `-kernel` on QEMU virt (aarch64) so no firmware
// stage runs; PCIe BARs come up unassigned (read as 0) and the
// kernel must do the assignment itself.
//
// Pool is a single bump-pointer over a configurable phys range.
// Per-arch boot calls `init_mmio_pool(base, len)` once before
// `assign_pci_bars`. On x86_64 the seabios firmware has already
// done the assignment, so we skip the pass entirely; on aarch64
// virt the pool covers `0x1000_0000 .. 0x3eff_0000` (~750 MiB).

use core::sync::atomic::AtomicU64;

static MMIO_POOL_BASE: AtomicU64 = AtomicU64::new(0);
static MMIO_POOL_END: AtomicU64 = AtomicU64::new(0);
static MMIO_POOL_NEXT: AtomicU64 = AtomicU64::new(0);
/// PCI bus address corresponding to `MMIO_POOL_BASE`. Equal to it
/// on identity-window hosts (QEMU virt, x86_64); on the BCM2711
/// the outbound window maps CPU `0x6_00000000` to PCI
/// `0xc0000000`, so BARs must be written with PCI addresses while
/// drivers map CPU addresses (Linux's `pci_resource_start` vs the
/// BAR contents, split by the host bridge window offset).
static MMIO_POOL_PCI_BASE: AtomicU64 = AtomicU64::new(0);

/// Initialise the PCIe-MMIO pool over an identity window (CPU
/// address == PCI address). Idempotent — re-init clobbers the
/// previous range + cursor.
pub fn init_mmio_pool(base: u64, len: u64) {
    init_mmio_pool_window(base, base, len);
}

/// Initialise the PCIe-MMIO pool over a translated outbound
/// window: allocations are CPU addresses in `[cpu_base, cpu_base +
/// len)`, written into BARs as the corresponding PCI addresses
/// from `pci_base`. Idempotent — re-init clobbers the previous
/// range + cursor.
pub fn init_mmio_pool_window(cpu_base: u64, pci_base: u64, len: u64) {
    MMIO_POOL_PCI_BASE.store(pci_base, Ordering::Release);
    MMIO_POOL_BASE.store(cpu_base, Ordering::Release);
    MMIO_POOL_END.store(cpu_base + len, Ordering::Release);
    MMIO_POOL_NEXT.store(cpu_base, Ordering::Release);
}

/// PCI address for a CPU address allocated from the pool.
fn pool_pci_addr(cpu: u64) -> u64 {
    cpu - MMIO_POOL_BASE.load(Ordering::Relaxed) + MMIO_POOL_PCI_BASE.load(Ordering::Relaxed)
}

/// CPU address for a BAR value inside the pool's PCI window, or
/// the value unchanged when it lies outside it (firmware-assigned
/// BARs, identity windows, no pool).
fn pool_cpu_addr(pci: u64) -> u64 {
    let base = MMIO_POOL_BASE.load(Ordering::Relaxed);
    let pci_base = MMIO_POOL_PCI_BASE.load(Ordering::Relaxed);
    let len = MMIO_POOL_END.load(Ordering::Relaxed).saturating_sub(base);
    if base != 0 && pci >= pci_base && pci - pci_base < len {
        pci - pci_base + base
    } else {
        pci
    }
}

/// Reserve a `size`-byte window aligned to `align`. Returns the
/// phys base or `None` if the pool is exhausted. `align` is
/// forced to a power of two (usually `size`).
pub fn allocate_pci_mmio(size: u64, align: u64) -> Option<u64> {
    let align = align.max(0x1000).next_power_of_two();
    loop {
        let cur = MMIO_POOL_NEXT.load(Ordering::Relaxed);
        let aligned = (cur + align - 1) & !(align - 1);
        let end = aligned.checked_add(size)?;
        if end > MMIO_POOL_END.load(Ordering::Relaxed) {
            return None;
        }
        if MMIO_POOL_NEXT
            .compare_exchange_weak(cur, end, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            return Some(aligned);
        }
    }
}

/// Errors from `assign_pci_bars`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AssignError {
    PoolExhausted,
}

/// Walk every device's BAR window. For each unprogrammed BAR
/// (phys == 0 but size > 0), allocate from the MMIO pool and
/// write the assignment back to cfg space. Sets the device's
/// PCI_COMMAND.MEM_SPACE bit so the BAR decode is enabled.
///
/// Skipped silently when the pool wasn't initialised (typical on
/// x86_64 where seabios already programmed BARs).
///
/// VMD children (issue #933 item 3) are the exception to both rules
/// above: their assignments come from the owning bridge's MEMBAR
/// aperture (see [`crate::vmd_domain`]), never the host pool —
/// a host-pool address would not route through the bridge — and a
/// BAR holding an address *outside* the aperture counts as
/// unprogrammed and is reassigned, since it cannot decode behind
/// the bridge either.
///
/// # Safety
/// `device` must be PCIe with cfg space writable; caller owns
/// the device exclusively for the duration of the call.
pub unsafe fn assign_unprogrammed_bars(device: &BusDevice) -> Result<u32, AssignError> {
    let domain = crate::vmd_domain::domain_for_device(device);
    if domain.is_none() && MMIO_POOL_BASE.load(Ordering::Acquire) == 0 {
        return Ok(0); // Pool not initialised — assume firmware did it.
    }
    let cfg_phys = match device.kind {
        BusKind::Pcie { cfg_phys, .. } => cfg_phys,
        _ => return Ok(0),
    };
    let mut assigned = 0u32;
    let mut idx = 0u8;
    while idx < NUM_BARS {
        // SAFETY: caller-asserted cfg-space ownership.
        let bar = match unsafe { read_bar(device, idx) } {
            Ok(b) => b,
            Err(_) => {
                idx += 1;
                continue;
            } // unimplemented slot
        };
        // Already programmed? Skip. (firmware path or earlier pass.)
        // For a VMD child, "programmed" additionally requires the
        // address to decode inside the bridge's MEMBAR aperture.
        let programmed = bar.phys.raw() != 0
            && match &domain {
                Some(d) => crate::vmd_domain::membar_window_of(d.segment, bar.phys.raw(), bar.size)
                    .is_some(),
                None => true,
            };
        if programmed {
            // A programmed VMD-child BAR already owns its range;
            // note it so aperture allocations route around it.
            if let Some(d) = &domain {
                crate::vmd_domain::note_occupied(d.segment, bar.phys.raw(), bar.size);
            }
            idx += if matches!(bar.kind, BarKind::Mmio64 { .. }) {
                2
            } else {
                1
            };
            continue;
        }
        // Allocation source: the bridge aperture for VMD children,
        // the host pool for everyone else.
        let alloc = |size: u64| -> Option<u64> {
            match &domain {
                Some(d) => crate::vmd_domain::allocate_domain_mmio(d.segment, size, size),
                None => allocate_pci_mmio(size, size),
            }
        };
        match bar.kind {
            BarKind::Mmio32 { prefetchable: _ } => {
                // Allocate + write low half. The pool hands out CPU
                // addresses; the BAR gets the PCI address (VMD
                // aperture allocations are already bus addresses).
                let base = match alloc(bar.size) {
                    Some(p) if domain.is_some() => p,
                    Some(p) => pool_pci_addr(p),
                    None => return Err(AssignError::PoolExhausted),
                };
                if base > u64::from(u32::MAX) {
                    return Err(AssignError::PoolExhausted);
                }
                let off = BAR0_OFFSET + (idx as u64) * 4;
                // SAFETY: cfg-space write at validated offset.
                let original = unsafe { cfg_read32(cfg_phys, off) };
                let type_bits = original & 0x0F;
                // SAFETY: same.
                unsafe {
                    cfg_write32(
                        cfg_phys,
                        off,
                        (base as u32 & BAR_MMIO_ADDR_MASK_32) | type_bits,
                    );
                }
                assigned += 1;
                idx += 1;
            }
            BarKind::Mmio64 { prefetchable: _ } => {
                let base = match alloc(bar.size) {
                    Some(p) if domain.is_some() => p,
                    Some(p) => pool_pci_addr(p),
                    None => return Err(AssignError::PoolExhausted),
                };
                let off_lo = BAR0_OFFSET + (idx as u64) * 4;
                let off_hi = off_lo + 4;
                // SAFETY: cfg-space writes at validated offsets.
                let orig_lo = unsafe { cfg_read32(cfg_phys, off_lo) };
                let type_bits = orig_lo & 0x0F;
                // SAFETY: off_lo/off_hi are BAR0_OFFSET + idx*4 with idx <
                // NUM_BARS, so both lie inside this device's 256-byte config
                // space at cfg_phys, whose ownership the caller asserted.
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    cfg_write32(
                        cfg_phys,
                        off_lo,
                        (base as u32 & BAR_MMIO_ADDR_MASK_32) | type_bits,
                    );
                    cfg_write32(cfg_phys, off_hi, (base >> 32) as u32);
                }
                assigned += 1;
                idx += 2;
            }
            BarKind::Io => {
                // I/O BARs not allocated by this pool. Skip.
                idx += 1;
            }
        }
    }
    if assigned > 0 {
        // Enable MEM_SPACE in the command register so the new BAR
        // window decodes.
        const COMMAND_OFFSET: u64 = 0x04;
        const CMD_MEM_SPACE: u32 = 1 << 1;
        // SAFETY: cfg-space access at validated offset.
        let cmd = unsafe { cfg_read32(cfg_phys, COMMAND_OFFSET) };
        // SAFETY: same.
        unsafe {
            cfg_write32(cfg_phys, COMMAND_OFFSET, cmd | CMD_MEM_SPACE);
        }
    }
    Ok(assigned)
}

/// Test-only: read back current pool state.
#[doc(hidden)]
pub fn pool_snapshot() -> (u64, u64, u64) {
    (
        MMIO_POOL_BASE.load(Ordering::Relaxed),
        MMIO_POOL_NEXT.load(Ordering::Relaxed),
        MMIO_POOL_END.load(Ordering::Relaxed),
    )
}
