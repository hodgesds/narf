// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! I/O ports for drivers: what [`crate::bar`] is for register windows.
//!
//! A driver reaches ports through a [`PortRegion`], which knows how many
//! there are, and gets one in one of these ways:
//!
//! - [`claim_ports`] for ports that ACPI, a table or the chipset names, or
//!   that are where the standard says (Linux `request_region`).
//! - [`claim_ports_muxed`] for ports that several drivers use in turn, for
//!   one access (`request_muxed_region`).
//! - [`map_io_bar`] for an I/O BAR (`pci_request_region`).
//!
//! Each is refused with [`BarError::Busy`] when somebody else holds one of
//! the ports. Only x86_64 has ports, and elsewhere every claim fails.

use narf_memory::iomem::{Reservation, ReserveError};
use narf_memory::ioport;

use crate::bar::{bar_owner, Bar, BarError, BarKind};
use crate::device::{BusDevice, BusKind};

/// Ports that a driver may use, from the first one on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PortRegion {
    base: u16,
    len: u32,
}

macro_rules! access {
    ($ty:ty, $read:ident, $write:ident, $in:ident, $out:ident) => {
        /// Read from the port `offset` ports into the region.
        ///
        /// # Safety
        /// The device must tolerate a read of this width there.
        #[inline]
        #[track_caller]
        pub unsafe fn $read(&self, offset: u16) -> $ty {
            let port = self.port(offset, <$ty>::BITS / 8);
            #[cfg(target_arch = "x86_64")]
            {
                // SAFETY: the port is in the region, which the driver holds,
                // and the read is the caller's to answer for.
                unsafe { narf_arch::x86_64::io_port::$in(port) }
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                let _ = port;
                <$ty>::MAX
            }
        }

        /// Write to the port `offset` ports into the region.
        ///
        /// # Safety
        /// The caller drives the device, and `value` is right for it.
        #[inline]
        #[track_caller]
        pub unsafe fn $write(&self, offset: u16, value: $ty) {
            let port = self.port(offset, <$ty>::BITS / 8);
            #[cfg(target_arch = "x86_64")]
            {
                // SAFETY: as for the read.
                unsafe { narf_arch::x86_64::io_port::$out(port, value) };
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                let _ = (port, value);
            }
        }
    };
}

impl PortRegion {
    /// Ports that somebody else reserved: the kernel, for a device that every
    /// PC has, or the driver whose handle this one is rebuilt from. Say at
    /// the call who that is.
    ///
    /// # Safety
    /// The caller may use the ports at the same time as whoever holds them.
    pub const unsafe fn shared(base: u16, len: u32) -> Self {
        // The region ends with the last port.
        let room = ioport::PORTS - base as u32;
        Self {
            base,
            len: if len < room { len } else { room },
        }
    }

    /// The first port.
    pub const fn base(&self) -> u16 {
        self.base
    }

    /// How many ports there are.
    pub const fn len(&self) -> u32 {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether an access of `width` bytes at `offset` lies in the region.
    #[inline]
    pub fn contains(&self, offset: u16, width: u32) -> bool {
        self.len
            .checked_sub(u32::from(offset))
            .is_some_and(|left| width <= left)
    }

    /// `len` of the ports, from `offset` on.
    pub fn subregion(&self, offset: u16, len: u32) -> Option<Self> {
        (len != 0 && self.contains(offset, len)).then(|| Self {
            base: self.base + offset,
            len,
        })
    }

    #[inline]
    #[track_caller]
    fn port(&self, offset: u16, width: u32) -> u16 {
        assert!(
            self.contains(offset, width),
            "port access at {offset:#x}+{width} escapes region len {:#x}",
            self.len
        );
        self.base + offset
    }

    access!(u8, read8, write8, inb, outb);
    access!(u16, read16, write16, inw, outw);
    access!(u32, read32, write32, inl, outl);
}

/// Ports that one driver holds. The same rules as for
/// [`crate::MmioClaim`] hold: a claim that drops gives them back.
#[derive(Debug)]
#[must_use = "dropping the claim gives the ports back"]
pub struct PortClaim {
    region: PortRegion,
    reservation: Reservation,
}

impl PortClaim {
    /// The ports, for as long as the claim is held.
    pub fn region(&self) -> PortRegion {
        self.region
    }

    /// Hold the ports until the kernel stops.
    pub fn keep(self) -> PortRegion {
        self.reservation.keep();
        self.region
    }
}

/// The error of a refused reservation, printed when somebody holds the ports.
fn refused(base: u16, len: u32, name: &str, error: ReserveError) -> BarError {
    match error {
        ReserveError::BadRange => BarError::Unimplemented,
        ReserveError::Busy(holder) => {
            let last = u32::from(base) + len - 1;
            crate::driver_match::claim_refused(
                name,
                format_args!("[io {base:#06x}-{last:#06x}]"),
                holder,
            );
            BarError::Busy(holder)
        }
        ReserveError::NoMemory => BarError::MappingFailed,
    }
}

/// Claim `len` ports from `base` on for `holder`, which names the device for
/// the driver that comes second and for `/proc/ioports`.
pub fn claim_ports(base: u16, len: u32, holder: &str) -> Result<PortClaim, BarError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(BarError::Unimplemented);
    }
    let reservation =
        ioport::reserve(base, len, holder).map_err(|error| refused(base, len, holder, error))?;
    Ok(PortClaim {
        region: PortRegion { base, len },
        reservation,
    })
}

/// Claim ports that several drivers use in turn, such as the index and data
/// port of a Super I/O chip. Waits while another driver claimed them this
/// way, so drop the claim right after the access. A driver that holds them
/// with [`claim_ports`] is a refusal.
pub async fn claim_ports_muxed(base: u16, len: u32, holder: &str) -> Result<PortClaim, BarError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(BarError::Unimplemented);
    }
    let reservation = ioport::reserve_muxed(base, len, holder)
        .await
        .map_err(|error| refused(base, len, holder, error))?;
    Ok(PortClaim {
        region: PortRegion { base, len },
        reservation,
    })
}

/// The ports of I/O BAR `idx`, which the function holds until it leaves the
/// bus. `Err` for a memory BAR and for one that firmware gave no address.
///
/// # Safety
/// As [`crate::read_bar`].
pub unsafe fn map_io_bar(device: &BusDevice, idx: u8) -> Result<PortRegion, BarError> {
    // SAFETY: forwarded.
    let bar = unsafe { crate::bar::read_bar(device, idx) }?;
    hold_io_bar(device, &bar)
}

/// [`map_io_bar`] for a BAR that was read before.
pub fn hold_io_bar(device: &BusDevice, bar: &Bar) -> Result<PortRegion, BarError> {
    if bar.kind != BarKind::Io || !cfg!(target_arch = "x86_64") {
        return Err(BarError::Unimplemented);
    }
    let BusKind::Pcie { addr, .. } = device.kind else {
        return Err(BarError::NotPcie);
    };
    let base = u16::try_from(bar.phys.raw()).map_err(|_| BarError::Unimplemented)?;
    let len = u32::try_from(bar.size).map_err(|_| BarError::Unimplemented)?;
    if base == 0 || len == 0 {
        return Err(BarError::Unimplemented);
    }
    // A BAR that does not decode all sixteen bits looks larger than it is.
    let len = len.min(ioport::PORTS - u32::from(base));
    let name = crate::pci_cfg::pci_name(addr);
    ioport::note_bar(bar_owner(addr), bar.idx, base, len, &name)
        .map_err(|error| refused(base, len, &name, error))?;
    Ok(PortRegion { base, len })
}

#[path = "ports_tests.rs"]
mod tests;
