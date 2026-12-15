// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable-module registration path for the USB4/Thunderbolt NHI
//! (registration-only, `-ENOSYS`). See `narf-drivers-net-e1000`.

const VENDOR: u16 = 0x8086;
/// Alder Lake-P Thunderbolt 4 NHI #0 (Linux
/// `PCI_DEVICE_ID_INTEL_ADL_NHI0`, pci.ids "Alder Lake-P
/// Thunderbolt 4 NHI #0"). This was 0x463f — the Alder Lake-P
/// Thunderbolt 4 PCIe Root Port #1, a 0604 bridge the NHI driver
/// must never claim (`nhi::matches_controller` rejects it); the
/// module registration now names the NHI function it describes.
/// Census: #3828 slice B.
const DEVICE: u16 = 0x463e;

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

pub fn register() {
    const NAME: &[u8] = b"usb4-nhi";
    // SAFETY: `NAME` is 'static; `probe_c` is a valid extern "C" fn.
    unsafe {
        narf_register_pci_driver(NAME.as_ptr(), NAME.len(), VENDOR, DEVICE, probe_c as usize);
    }
}
