// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PhysAddr;

use super::*;
use crate::DeviceId;

/// A function on a segment no host bridge decodes, so the registry never
/// holds it.
fn fake(device: u8, function: u8, vendor: u16, class: u32) -> BusDevice {
    let addr = PcieAddr::new(0xfffe, 0x40, device, function);
    BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor,
            device: 0x1234,
            class,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: PhysAddr::new(0),
        },
    }
}

struct Forget(Vec<BusAddr>);
impl Drop for Forget {
    fn drop(&mut self) {
        for addr in &self.0 {
            __remove_links_of_for_test(*addr);
        }
    }
}

/// `device_link_add` / `device_link_remove`: stateless links only, no link
/// to itself, none that closes a cycle (`device_is_dependent`), and a
/// second add of the same pair takes a reference.
fn smoke_device_link_add_and_remove() -> TestResult {
    let (a, b, c) = (
        pci(0xfffe, 0x41, 0, 0),
        pci(0xfffe, 0x41, 1, 0),
        pci(0xfffe, 0x41, 2, 0),
    );
    let _forget = Forget(alloc::vec![a, b, c]);
    if device_link_add(b, a, 0) != Err(DeviceLinkError::Unsupported)
        || device_link_add(b, a, DL_FLAG_STATELESS | DL_FLAG_AUTOREMOVE_CONSUMER)
            != Err(DeviceLinkError::Unsupported)
        || device_link_add(a, a, DL_FLAG_STATELESS) != Err(DeviceLinkError::SameDevice)
    {
        return TestResult::Fail("managed and self links must be refused");
    }
    // b consumes a, c consumes b.
    if device_link_add(b, a, DL_FLAG_STATELESS).is_err()
        || device_link_add(c, b, DL_FLAG_STATELESS | DL_FLAG_PM_RUNTIME).is_err()
    {
        return TestResult::Fail("a stateless link must be added");
    }
    // a -> b -> c: a link making a consume c would close the cycle.
    if device_link_add(a, c, DL_FLAG_STATELESS) != Err(DeviceLinkError::Dependent)
        || device_link_add(a, b, DL_FLAG_STATELESS) != Err(DeviceLinkError::Dependent)
    {
        return TestResult::Fail("a link onto a dependent must be refused");
    }
    if suppliers_of(b) != [a] || consumers_of(b) != [c] || !suppliers_of(a).is_empty() {
        return TestResult::Fail("supplier / consumer lists are wrong");
    }
    // A second add of the pair is the same link with another reference.
    let again = device_link_add(b, a, DL_FLAG_STATELESS | DL_FLAG_PM_RUNTIME);
    if again.map(|l| l.flags) != Ok(DL_FLAG_STATELESS | DL_FLAG_PM_RUNTIME) {
        return TestResult::Fail("a duplicate add must return the link with the new flags");
    }
    if !device_link_remove(b, a) || suppliers_of(b) != [a] {
        return TestResult::Fail("one remove must leave the referenced link");
    }
    if !device_link_remove(b, a) || !suppliers_of(b).is_empty() || device_link_remove(b, a) {
        return TestResult::Fail("the last reference must remove the link");
    }
    TestResult::Pass
}
kernel_test_in!("bus/device_link", smoke_device_link_add_and_remove);

/// drivers/pci/quirks.c: `quirk_gpu_hda` / `quirk_gpu_usb` /
/// `quirk_gpu_usb_typec_ucsi` link a GPU's functions 1 / 2 / 3 to its
/// display function 0, only when function 0 is a display device; and
/// `quirk_jmicron_async_suspend` marks a multi-function JMicron AHCI.
fn smoke_device_link_pci_gpu_fixups() -> TestResult {
    let gpu = fake(0, 0, 0x1002, 0x030000);
    let hda = fake(0, 1, 0x1002, 0x040300);
    let usb = fake(0, 2, 0x1002, 0x0c0330);
    let ucsi = fake(0, 3, 0x1002, 0x0c8000);
    // NVIDIA HDA whose function 0 is not a display device.
    let bridge = fake(1, 0, 0x10de, 0x060400);
    let lone_hda = fake(1, 1, 0x10de, 0x040300);
    // Intel HDA: no quirk.
    let intel = fake(2, 1, 0x8086, 0x040300);
    let jmicron = fake(3, 0, 0x197b, 0x010601);
    let all = [gpu, hda, usb, ucsi, bridge, lone_hda, intel, jmicron];
    let _forget = Forget(all.iter().map(|d| d.addr).collect());
    let sibling_of = |dev: BusDevice| {
        move |function: u8| {
            let BusKind::Pcie { addr, .. } = dev.kind else {
                return None;
            };
            all.iter().copied().find(|d| {
                matches!(d.kind, BusKind::Pcie { addr: other, .. }
                    if other.device == addr.device && other.function == function)
            })
        }
    };
    for dev in all {
        apply_fixups(&dev, dev.addr == jmicron.addr, sibling_of(dev));
    }
    if suppliers_of(hda.addr) != [gpu.addr]
        || suppliers_of(usb.addr) != [gpu.addr]
        || suppliers_of(ucsi.addr) != [gpu.addr]
    {
        return TestResult::Fail("GPU functions 1-3 must consume the display function");
    }
    let link = links()
        .into_iter()
        .find(|l| l.consumer == hda.addr)
        .map(|l| l.flags);
    if link != Some(DL_FLAG_STATELESS | DL_FLAG_PM_RUNTIME) {
        return TestResult::Fail("pci_create_device_link adds STATELESS | PM_RUNTIME");
    }
    if !suppliers_of(lone_hda.addr).is_empty() || !suppliers_of(intel.addr).is_empty() {
        return TestResult::Fail("no link without a display function 0 or for other vendors");
    }
    if !async_suspend_quirked(jmicron.addr) || async_suspend_quirked(gpu.addr) {
        return TestResult::Fail("only the multi-function JMicron AHCI loses async suspend");
    }
    TestResult::Pass
}
kernel_test_in!("bus/device_link", smoke_device_link_pci_gpu_fixups);

/// `probing_device` names the device of the probe running on this CPU and
/// nests.
fn smoke_device_link_probing_device() -> TestResult {
    let (outer, inner) = (pci(0xfffe, 0x42, 0, 0), pci(0xfffe, 0x42, 1, 0));
    if probing_device().is_some() {
        return TestResult::Fail("no probe is running");
    }
    let outer_scope = enter_probe(outer);
    let inner_scope = enter_probe(inner);
    let seen = probing_device();
    drop(inner_scope);
    let back = probing_device();
    drop(outer_scope);
    if seen != Some(inner) || back != Some(outer) || probing_device().is_some() {
        return TestResult::Fail("the probe context must nest and unwind");
    }
    TestResult::Pass
}
kernel_test_in!("bus/device_link", smoke_device_link_probing_device);

/// VMD LTR quirk (#3828): NVMe behind a client VMD bridge with
/// BIOS-unset LTR gets 0x1003 in both latency words; every other
/// shape is left untouched.
fn smoke_vmd_ltr_quirk_decision() -> TestResult {
    let nvme = 0x010802u32;
    // Alder Lake-P VMD bridge 0x4c3d, LTR present and zero.
    if vmd_ltr_quirk_write(nvme, Some(0x4c3d), Some(0)) != Some(0x1003_1003) {
        return TestResult::Fail("VMD NVMe with unset LTR must get the quirk value");
    }
    // BIOS already set max-snoop: skip (Linux checks value|scale).
    if vmd_ltr_quirk_write(nvme, Some(0x4c3d), Some(0x0000_1003)).is_some()
        || vmd_ltr_quirk_write(nvme, Some(0x4c3d), Some(0x0000_0400)).is_some()
    {
        return TestResult::Fail("BIOS-set LTR must not be overwritten");
    }
    // No LTR capability, no VMD domain, server VMD bridge: skip.
    if vmd_ltr_quirk_write(nvme, Some(0x4c3d), None).is_some()
        || vmd_ltr_quirk_write(nvme, None, Some(0)).is_some()
        || vmd_ltr_quirk_write(nvme, Some(0x201d), Some(0)).is_some()
        || vmd_ltr_quirk_write(nvme, Some(0x28c0), Some(0)).is_some()
    {
        return TestResult::Fail("quirk must not fire outside client VMD + LTR cap");
    }
    // Non-NVMe endpoint behind VMD: skip (class-registered quirk).
    if vmd_ltr_quirk_write(0x010601, Some(0x4c3d), Some(0)).is_some() {
        return TestResult::Fail("quirk is storage-express only");
    }
    if VMD_DEVICE_LTR != 0x1003 || VMD_LTR_QUIRK_BRIDGES.len() != 6 {
        return TestResult::Fail("VMD LTR constants drifted from Linux");
    }
    TestResult::Pass
}
kernel_test_in!("bus/device_link", smoke_vmd_ltr_quirk_decision);
