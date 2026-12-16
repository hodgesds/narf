// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable-module registration path for the HD Audio controller driver.
//!
//! Registration-only for now: the probe thunk returns `-ENOSYS` until
//! the remaining body-port slice (slices 1–2 are the shared
//! [`crate::codec`] geometry and ring cursors; the PCM+mixer KABI
//! #3962 has merged) can register a real card through
//! `narf_snd_card_register` (`modules/src/kabi_sound.rs`) — registering
//! a card whose ops no body answers would publish a dead card. It
//! registers every id in
//! [`crate::ids`] — the same table the built-in driver binds — so the two
//! builds cannot drift. See `narf-drivers-net-bnxt` for the registration-only
//! shape.
//!
//! A module build links ONLY the `narf_register_pci_driver` KSYMTAB import —
//! no kernel crates — so the `.ko`'s undefined-symbol set stays within the
//! exported ABI (cargo narf's `nm -u` gate enforces it).

use crate::ids::{HDA_AMD_RADEON_VENDOR, HDA_ATI_HDMI_NS_DEVICES, HDA_PCI_IDS};

const ATI_HDMI_NAME: &str = "hda-ati-hdmi";

unsafe extern "C" {
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
}

extern "C" fn probe_c(_dev_token: u64, _reserved: u64) -> i32 {
    // -ENOSYS: the HDA body is not yet ported onto the PCM KABI
    // (#3962 merged; BAR/DMA/codec-walk slice remains, #3963).
    -38
}

fn register_one(name: &'static str, vendor: u16, device: u16) {
    // SAFETY: `name` is 'static; `probe_c` is a valid extern "C" fn.
    // The loader unregisters every match before unmapping this image.
    unsafe {
        narf_register_pci_driver(name.as_ptr(), name.len(), vendor, device, probe_c as usize);
    }
}

pub fn register() {
    for &(name, vendor, device) in HDA_PCI_IDS {
        register_one(name, vendor, device);
    }
    for &device in HDA_ATI_HDMI_NS_DEVICES {
        register_one(ATI_HDMI_NAME, HDA_AMD_RADEON_VENDOR, device);
    }
}
