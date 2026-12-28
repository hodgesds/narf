// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::{fake_pcie, FakeWindow};
use crate::pci::{self, device_power::DevicePower, PciError, PciPowerState};
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};
fn endpoint_power_restores_config_before_mastering() -> TestResult {
    let cfg = FakeWindow::new(4096);
    // SAFETY: owned ECAM page stays live throughout the scoped mapping.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[(narf_memory::PhysAddr::new(cfg.phys), cfg.ptr, 4096)])
    };
    let dev = fake_pcie(0x7f33, 1, 0x10ec, 0x8125, 0x020000, cfg.phys);
    cfg.write32(4, 0x0010_0406);
    cfg.write32(0x34, 0x80);
    cfg.write32(0x80, 0x4803_a001);
    cfg.write32(0x84, 0x1234_0000);
    cfg.write32(0xa0, 0x0002_0010); // PCIe v2
    cfg.write32(0xa8, 0xdead_2860);
    cfg.write32(0xb0, 0xbeef_0103);
    cfg.write32(0xc8, 0x0000_0400);
    cfg.write32(0xd0, 0x0000_0002);
    cfg.write32(0x100, 0x1201_0018);
    cfg.write32(0x104, 0x7654_3210); // LTR
    cfg.write32(0x120, 0x0001_001e);
    cfg.write32(0x128, 0x1122_000f);
    cfg.write32(0x12c, 0x5678);
    cfg.write32(0x10, 0xdf10_0000);
    let cap = Cap::<crate::BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let power = DevicePower::new(cap, dev);
    kt_assert_eq!(power.park(), Ok(()));
    kt_assert_eq!(pci::read_command(&cap, &dev), Ok(0x402));
    kt_assert_eq!(power.suspend(1), Ok(()));
    kt_assert_eq!(pci::power_state(&cap, &dev), Ok(Some(PciPowerState::D3Hot)));
    // Simulate device register loss while PMCSR/capability headers remain.
    for off in [0x10, 0xa8, 0xb0, 0xc8, 0xd0, 0x104, 0x128, 0x12c] {
        cfg.write32(off, 0);
    }
    kt_assert_eq!(power.resume(), Ok(()));
    kt_assert_eq!(cfg.read32(0x10), 0xdf10_0000);
    kt_assert_eq!(cfg.read32(0xa8), 0x2860); // only control, never status
    kt_assert_eq!(cfg.read32(0xb0), 0x0103);
    kt_assert_eq!(cfg.read32(0xc8), 0x0400);
    kt_assert_eq!(cfg.read32(0x104), 0x7654_3210);
    kt_assert_eq!(cfg.read32(0x128), 0x1122_000f);
    kt_assert_eq!(cfg.read32(0x12c), 0x5678);
    kt_assert_eq!(pci::read_command(&cap, &dev), Ok(0x402));
    kt_assert_eq!(power.enable(), Ok(()));
    kt_assert_eq!(pci::read_command(&cap, &dev), Ok(0x406));
    kt_assert_eq!(power.disable_l1(), Ok(()));
    kt_assert_eq!(cfg.read32(0xb0) & 3, 1);
    // A lost PME enable receipt still requires rollback to disarm the
    // source; it must not silently become an unowned wake producer.
    kt_assert_eq!(power.park(), Ok(()));
    {
        let _fault =
            pci::pme::__test_arm_readback_failure(narf_memory::PhysAddr::new(cfg.phys), None);
        kt_assert_eq!(power.suspend(1), Err(PciError::NotReady));
        kt_assert_eq!(cfg.read32(0x84) & 0x100, 0x100);
    }
    kt_assert_eq!(power.resume(), Ok(()));
    kt_assert_eq!(cfg.read32(0x84) & 0x100, 0);
    kt_assert_eq!(power.enable(), Ok(()));
    cap.revoke();
    kt_assert_eq!(power.park(), Err(PciError::AuthorityRevoked));
    kt_assert_eq!(power.resume(), Err(PciError::AuthorityRevoked));
    kt_assert_eq!(power.enable(), Err(PciError::AuthorityRevoked));
    TestResult::Pass
}
kernel_test_in!(
    "bus/pci-power",
    endpoint_power_restores_config_before_mastering
);
