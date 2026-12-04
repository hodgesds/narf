// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VirtIO I2C adapter driver.
//!
//! Exposes an I2C bus host over the VirtIO transport, allowing
//! virtual machines to control I2C devices on the host or in
//! emulated topologies.
//!
//! References: `linux/drivers/i2c/busses/i2c-virtio.c`

extern crate alloc;

pub fn register_pci_driver() {
    // Placeholder: VirtIO device ID 34
}
