// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable-module registration path for bochs-display (registration-only).
//!
//! The probe thunk returns `-ENOSYS` because the device datapath ABI is not
//! yet exported; this proves the `.ko` builds, loads and registers its PCI
//! match through the KSYMTAB export. See `narf-drivers-net-e1000`.

const VENDOR: u16 = 0x1234;
const DEVICE: u16 = 0x1111;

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
    -38
}

pub fn register() -> i32 {
    const NAME: &[u8] = b"bochs-display";
    // SAFETY: `NAME` is 'static; `probe_c` is a valid extern "C" fn.
    // The status propagates: a failed registration fails module init,
    // and the loader withdraws this owner's rows instead of leaving a
    // match pointing into unloaded text.
    unsafe { narf_register_pci_driver(NAME.as_ptr(), NAME.len(), VENDOR, DEVICE, probe_c as usize) }
}
