// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Who holds which I/O port (Linux `kernel/resource.c`, the busy regions of
//! `ioport_resource`).
//!
//! A port has no page and no capability of its own: whoever runs in the
//! kernel can write to it. So this table is the only place that knows whose
//! it is. The rules are those of [`crate::iomem`], in a table of its own:
//!
//! - [`reserve`] is `request_region`.
//! - [`reserve_muxed`] is `request_muxed_region`, for the few ports that
//!   several drivers use in turn: the index and data port of a Super I/O
//!   chip, or of the power management registers of an AMD chipset. The
//!   second driver waits until the first one has given them back.
//! - [`note_bar`] is `pci_request_region` for an I/O BAR.
//! - [`note_fixed`] is for ports the kernel itself uses, and
//!   [`note_standard`] for those that every PC has.

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::waker_list::WakerList;

use crate::iomem::{self, Lock, Region, Reservation, ReserveError, Table};

/// How many ports there are (`IO_SPACE_LIMIT` + 1).
pub const PORTS: u32 = 0x1_0000;

static TABLE: Lock = IrqSafeSpinLock::new(Table::new());

/// Who waits for a muxed claim (`muxed_resource_wait`).
static WAITING: WakerList = WakerList::new();

/// Ports that every PC has and the kernel uses (`standard_io_resources`,
/// `arch/x86/kernel/setup.c`).
const STANDARD: [(u16, u32, &str); 10] = [
    (0x00, 0x20, "dma1"),
    (0x20, 0x02, "pic1"),
    (0x40, 0x04, "timer0"),
    (0x50, 0x04, "timer1"),
    (0x60, 0x01, "keyboard"),
    (0x64, 0x01, "keyboard"),
    (0x80, 0x10, "dma page reg"),
    (0xA0, 0x02, "pic2"),
    (0xC0, 0x20, "dma2"),
    (0xF0, 0x10, "fpu"),
];

/// Whether `len` ports from `port` on are there.
fn exist(port: u16, len: u32) -> bool {
    u32::from(port)
        .checked_add(len)
        .is_some_and(|end| end <= PORTS)
}

/// Reserve `len` ports from `port` on for `holder` alone (`request_region`).
pub fn reserve(port: u16, len: u32, holder: &str) -> Result<Reservation, ReserveError> {
    if !exist(port, len) {
        return Err(ReserveError::BadRange);
    }
    iomem::reserve_in(&TABLE, u64::from(port), u64::from(len), holder)
}

/// Reserve ports that several drivers use in turn, for one access
/// (`request_muxed_region`). This waits while another muxed claim has them,
/// so give them back soon. A driver that holds them for good is
/// [`ReserveError::Busy`].
pub async fn reserve_muxed(port: u16, len: u32, holder: &str) -> Result<Reservation, ReserveError> {
    if !exist(port, len) {
        return Err(ReserveError::BadRange);
    }
    iomem::reserve_muxed_in(&TABLE, &WAITING, u64::from(port), u64::from(len), holder).await
}

/// Record that the PCI function `owner` uses its I/O BAR `index`, which is at
/// `port`. See [`iomem::note_bar`].
pub fn note_bar(
    owner: u64,
    index: u8,
    port: u16,
    len: u32,
    function: &str,
) -> Result<(), ReserveError> {
    if !exist(port, len) {
        return Err(ReserveError::BadRange);
    }
    iomem::note_bar_in(
        &TABLE,
        owner,
        index,
        u64::from(port),
        u64::from(len),
        function,
    )
}

/// The PCI function `owner` left the bus.
pub fn forget_bars(owner: u64) {
    iomem::forget_bars_in(&TABLE, owner);
}

/// Record ports that the kernel itself uses, for good.
pub fn note_fixed(port: u16, len: u32, name: &str) {
    iomem::note_fixed_in(&TABLE, u64::from(port), u64::from(len), name);
}

/// Record the ports that every PC has (`reserve_standard_io_resources`).
/// Before the first driver asks for any.
pub fn note_standard() {
    note_standard_in(&TABLE);
}

fn note_standard_in(table: &'static Lock) {
    for (port, len, name) in STANDARD {
        iomem::note_fixed_in(table, u64::from(port), u64::from(len), name);
    }
}

/// Every held range, by port.
pub fn snapshot() -> alloc::vec::Vec<Region> {
    iomem::snapshot_of(&TABLE)
}

#[cfg(feature = "kernel-test")]
#[path = "ioport_tests.rs"]
mod tests;
