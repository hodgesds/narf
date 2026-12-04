// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VirtIO Crypto adapter driver.
//!
//! Exposes a cryptographic hardware accelerator over the VirtIO
//! transport, allowing virtual machines to offload crypto operations.
//!
//! References: `linux/drivers/crypto/virtio/`

extern crate alloc;

/// Register the VirtIO Crypto driver.
pub fn register_pci_driver() {
    // Placeholder: VirtIO device ID 20
}
