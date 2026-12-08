// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Port I/O on an I/O BAR for the sysfs `resource<N>` files.
//!
//! Linux: `pci_resource_io` (`drivers/pci/pci-sysfs.c`): one 1-, 2- or
//! 4-byte port access at `start + offset`; an offset past the BAR reads as
//! end of file, an access running past it or of another width is
//! `-EINVAL`. Without I/O port space (`!CONFIG_HAS_IOPORT`, NARF aarch64)
//! the file answers `-ENXIO`.

use crate::pci_driver_core::PciOpError;

/// Outcome of a resource I/O access.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ResourceIoError {
    /// `-EINVAL` (bad width or range).
    Invalid,
    /// `-ENXIO` (no I/O port space on this architecture).
    NoIoPorts,
}

impl From<PciOpError> for ResourceIoError {
    fn from(_: PciOpError) -> Self {
        ResourceIoError::Invalid
    }
}

/// Access the I/O BAR `[start, end]` at `offset`: reads fill `buf`, writes
/// send it. Returns the bytes transferred (0 past the BAR).
pub fn resource_io(
    start: u64,
    end: u64,
    offset: u64,
    buf: &mut [u8],
    write: bool,
) -> Result<usize, ResourceIoError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(ResourceIoError::NoIoPorts);
    }
    let port = start.checked_add(offset).ok_or(ResourceIoError::Invalid)?;
    if port > end {
        return Ok(0);
    }
    let count = buf.len() as u64;
    if count == 0 || port + count - 1 > end {
        return Err(ResourceIoError::Invalid);
    }
    if !matches!(count, 1 | 2 | 4) || port + count - 1 > u64::from(u16::MAX) {
        return Err(ResourceIoError::Invalid);
    }
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::io_port::{inb, inl, inw, outb, outl, outw};
        let port = port as u16;
        // SAFETY: the port lies inside the function's own decoded I/O BAR
        // (`[start, end]` from its sized resource), at CPL 0.
        unsafe {
            match (count, write) {
                (1, true) => outb(port, buf[0]),
                (1, false) => buf[0] = inb(port),
                (2, true) => outw(port, u16::from_le_bytes([buf[0], buf[1]])),
                (2, false) => buf.copy_from_slice(&inw(port).to_le_bytes()),
                (_, true) => outl(port, u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])),
                (_, false) => buf.copy_from_slice(&inl(port).to_le_bytes()),
            }
        }
        Ok(count as usize)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = write;
        Err(ResourceIoError::NoIoPorts)
    }
}
