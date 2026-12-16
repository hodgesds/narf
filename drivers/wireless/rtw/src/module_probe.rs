// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable-module registration path for the Realtek rtw89 family.
//!
//! Registration-only: the probe thunk returns `-ENOSYS` because rtw89
//! does not build into the `.ko` at all yet (it has no platform shims;
//! every file names kernel crates directly). The rtw88 PCIe ids are
//! registered by `rtw88::pci_kabi`, whose probe likewise refuses until
//! the rtw88 PCI owner compiles in the module. The built-in build
//! registers the full id tables and drives both families natively.
//!
//! A module build links ONLY the `narf_register_pci_driver` KSYMTAB import
//! here — no kernel crates — so the `.ko`'s undefined-symbol set stays
//! within the exported ABI (cargo narf's `nm -u` gate enforces it).

/// Realtek.
const REALTEK_VENDOR: u16 = 0x10EC;

/// rtw89 PCIe ids (`rtw89::ALL_DEV_IDS`): RTL8852AE/8852AE_VT/8852BE/
/// 8852BE_ALT/8852CE/8851BE/8922AE/8922AE_ALT.
const RTW89_DIDS: &[u16] = &[
    0x8852, 0xA85A, 0xB852, 0xB85B, 0xC852, 0xB851, 0x8922, 0x892B,
];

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
    // -ENOSYS: rtw89 has no module datapath yet.
    -38
}

pub fn register() {
    for &device in RTW89_DIDS {
        // SAFETY: the name is 'static; `probe_c` is a valid extern "C" fn.
        // The loader unregisters every match before unmapping this image.
        unsafe {
            narf_register_pci_driver(
                b"rtw89-module".as_ptr(),
                b"rtw89-module".len(),
                REALTEK_VENDOR,
                device,
                probe_c as usize,
            );
        }
    }
}
