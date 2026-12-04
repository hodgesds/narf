// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VirtIO Video adapter driver.
//!
//! Exposes a video decoding and encoding hardware accelerator over the
//! VirtIO transport.
//!
//! References: `linux/drivers/media/virtio/`

extern crate alloc;

/// Register the VirtIO Video driver.
pub fn register_pci_driver() {
    // Placeholder: VirtIO device ID 30
}
