// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The bus state behind the PCI sysfs files: link-speed strings,
//! `driver_override`, the AER counters, `reset_method`, the ROM enable
//! latch, slots and IOMMU groups. Hardware-dependent cases skip when the
//! machine has no such function (no PCIe ports, no IOMMU, no ROM).

use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::addr::{BusAddr, PcieAddr};
use crate::pci_driver_core::{self as core_, PciOpError};
use crate::pci_link::{self, link_speed, sls_to_speed, speed_string, supported_speeds};
use crate::pcie_aer_stats::{self as aer, AerSeverity};

fn smoke_pci_link_speed_strings() -> TestResult {
    // `pci_speed_string` / `pcie_link_speed[]` / `pcie_get_supported_speeds`.
    let cases = [
        (speed_string(pci_link::PCIE_SPEED_2_5GT), "2.5 GT/s PCIe"),
        (speed_string(pci_link::PCIE_SPEED_5_0GT), "5.0 GT/s PCIe"),
        (speed_string(pci_link::PCIE_SPEED_8_0GT), "8.0 GT/s PCIe"),
        (speed_string(pci_link::PCIE_SPEED_16_0GT), "16.0 GT/s PCIe"),
        (speed_string(pci_link::PCIE_SPEED_32_0GT), "32.0 GT/s PCIe"),
        (speed_string(pci_link::PCIE_SPEED_64_0GT), "64.0 GT/s PCIe"),
        (speed_string(pci_link::PCI_SPEED_UNKNOWN), "Unknown"),
        (speed_string(0x06), "(null)"),
    ];
    if let Some((got, want)) = cases.iter().find(|(g, w)| g != w) {
        let _ = (got, want);
        return TestResult::Fail("pci_speed_string table mismatch");
    }
    // LNKCAP2 SLSV (bits 1..7) wins over LNKCAP SLS when nonzero.
    if sls_to_speed(supported_speeds(0x104, 0x1e)) != pci_link::PCIE_SPEED_16_0GT
        || sls_to_speed(supported_speeds(0x103, 0x1e)) != pci_link::PCIE_SPEED_8_0GT
        || sls_to_speed(supported_speeds(0x42, 0)) != pci_link::PCIE_SPEED_5_0GT
    {
        return TestResult::Fail("supported-speed vector");
    }
    if link_speed(0) != pci_link::PCI_SPEED_UNKNOWN || link_speed(7) != pci_link::PCI_SPEED_UNKNOWN
    {
        return TestResult::Fail("reserved link speed encodings must be Unknown");
    }
    // Every PCIe function reads a speed from the table.
    for d in crate::registry::devices() {
        if !pci_link::is_pcie(&d) {
            continue;
        }
        let Some(max) = pci_link::max_link_speed(&d) else {
            return TestResult::Fail("PCIe function without a readable LNKCAP");
        };
        if !max.ends_with("GT/s PCIe") && max != "Unknown" {
            return TestResult::Fail("max_link_speed outside the Linux table");
        }
    }
    TestResult::Pass
}
kernel_test_in!("bus/pci_sysfs", smoke_pci_link_speed_strings);

/// `pcie_get_speed_cap` / `pcie_get_width_cap` and `pcie_bandwidth_available`:
/// the narrowest link of a chain wins, a tie goes to the link nearer the
/// root, and each PCIe function's caps come from the Linux tables.
fn smoke_pci_link_caps_and_available_bandwidth() -> TestResult {
    use pci_link::{
        narrowest_link, speed_mbps, PCIE_LNK_WIDTH_UNKNOWN, PCIE_SPEED_16_0GT, PCIE_SPEED_2_5GT,
        PCIE_SPEED_32_0GT, PCIE_SPEED_8_0GT, PCI_SPEED_UNKNOWN,
    };
    if speed_mbps(PCIE_SPEED_2_5GT) != 2000
        || speed_mbps(PCIE_SPEED_8_0GT) != 7876
        || speed_mbps(PCIE_SPEED_16_0GT) != 15753
        || speed_mbps(PCI_SPEED_UNKNOWN) != 0
    {
        return TestResult::Fail("PCIE_SPEED2MBS_ENC");
    }
    // GPU Gen4 x16 behind its own Gen4 x16 switch, a Gen3 x16 root port.
    let chain = [
        (PCIE_SPEED_16_0GT, 16),
        (PCIE_SPEED_16_0GT, 16),
        (PCIE_SPEED_8_0GT, 16),
    ];
    if narrowest_link(chain) != (PCIE_SPEED_8_0GT, 16)
        || narrowest_link([(PCIE_SPEED_32_0GT, 4), (PCIE_SPEED_8_0GT, 16)])
            != (PCIE_SPEED_8_0GT, 16)
        || narrowest_link([(PCIE_SPEED_16_0GT, 8), (PCIE_SPEED_8_0GT, 16)])
            != (PCIE_SPEED_8_0GT, 16)
        || narrowest_link([]) != (PCI_SPEED_UNKNOWN, PCIE_LNK_WIDTH_UNKNOWN)
    {
        return TestResult::Fail("pcie_bandwidth_available fold");
    }
    for d in crate::registry::devices() {
        if !pci_link::is_pcie(&d) {
            continue;
        }
        let width = pci_link::width_cap(&d);
        if pci_link::max_link_width(&d) != Some(u32::from(width)) {
            return TestResult::Fail("pcie_get_width_cap differs from max_link_width");
        }
        if pci_link::max_link_speed(&d) != Some(speed_string(pci_link::speed_cap(&d))) {
            return TestResult::Fail("pcie_get_speed_cap differs from max_link_speed");
        }
    }
    // `pci_configure_ltr`: endpoint, switch ports, root port, nearest first.
    use pci_link::ltr_chain;
    if !ltr_chain([(true, false), (true, false), (true, false), (true, true)])
        || ltr_chain([(true, false), (false, false), (true, true)])
        || !ltr_chain([(true, false), (true, true), (false, false)])
        || ltr_chain([(true, false), (true, false)])
        || ltr_chain([(false, true)])
        || ltr_chain([])
    {
        return TestResult::Fail("ltr_path chain");
    }
    TestResult::Pass
}
kernel_test_in!("bus/pci_sysfs", smoke_pci_link_caps_and_available_bandwidth);

fn smoke_pci_driver_override_store() -> TestResult {
    let addr = BusAddr::Pcie(PcieAddr::new(0x7f45, 0, 2, 0));
    let r = (|| {
        if core_::driver_override_show(addr) != "(null)\n" {
            return Err("unset override must read (null)");
        }
        // The value stops at the first newline (`__device_set_driver_override`).
        core_::set_driver_override(addr, b"vfio-pci\nignored").map_err(|_| "store failed")?;
        if core_::driver_override_show(addr) != "vfio-pci\n" {
            return Err("override not stored up to the newline");
        }
        // A lone newline clears it.
        core_::set_driver_override(addr, b"\n").map_err(|_| "clear failed")?;
        if core_::driver_override(addr).is_some() {
            return Err("newline did not clear the override");
        }
        // PAGE_SIZE - 1 bytes or more is -EINVAL.
        let long = alloc::vec![b'a'; 4095];
        if core_::set_driver_override(addr, &long) != Err(PciOpError::Invalid) {
            return Err("oversized override accepted");
        }
        Ok(())
    })();
    let _ = core_::set_driver_override(addr, b"");
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/pci_sysfs", smoke_pci_driver_override_store);

fn smoke_pci_aer_stats_format() -> TestResult {
    let addr = BusAddr::Pcie(PcieAddr::new(0x7f46, 0, 3, 0));
    // RxErr + unnamed bit 1 + masked BadTLP: one event.
    aer::record_device(addr, AerSeverity::Correctable, 0x43, 0x40);
    aer::record_device(addr, AerSeverity::Fatal, 1 << 4, 0);
    aer::record_rootport(addr, 0x01 | 0x04 | 0x40);
    aer::record_rootport(addr, 0x04);
    let cor = aer::dev_correctable(addr);
    let fatal = aer::dev_fatal(addr);
    let totals = aer::rootport_totals(addr);
    aer::forget(addr);
    let want_cor = "RxErr 1\ndev_cor_errs_bit[1] 1\nBadTLP 0\nBadDLLP 0\nRollover 0\n\
                    Timeout 0\nNonFatalErr 0\nCorrIntErr 0\nHeaderOF 0\nTOTAL_ERR_COR 1\n";
    if cor != want_cor {
        return TestResult::Fail("aer_dev_correctable format");
    }
    if !fatal.contains("DLP 1\n") || !fatal.ends_with("TOTAL_ERR_FATAL 1\n") {
        return TestResult::Fail("aer_dev_fatal format");
    }
    if totals != (1, 1, 1) {
        return TestResult::Fail("root-port totals");
    }
    if aer::dev_nonfatal(addr).lines().last() != Some("TOTAL_ERR_NONFATAL 0") {
        return TestResult::Fail("forgotten counters must read zero");
    }
    TestResult::Pass
}
kernel_test_in!("bus/pci_sysfs", smoke_pci_aer_stats_format);

fn smoke_pci_reset_method_store() -> TestResult {
    use crate::pci_reset::{reset_method_show, reset_method_store, reset_supported_at_add};
    let Some(d) = crate::registry::devices()
        .into_iter()
        .find(|d| crate::pci_cfg::pcie_addr(d).is_some() && reset_supported_at_add(d))
    else {
        return TestResult::Skip("no function with a reset method");
    };
    let default = reset_method_show(&d);
    let r = (|| {
        if !default.ends_with('\n') || default.trim_end().is_empty() {
            return Err("reset_method must list the probed methods");
        }
        if default
            .trim_end()
            .split(' ')
            .any(|m| !crate::pci_reset::METHOD_NAMES[1..].contains(&m))
        {
            return Err("unknown method name");
        }
        // An empty write disables every method: an empty read.
        reset_method_store(&d, b"\n").map_err(|_| "disable failed")?;
        if !reset_method_show(&d).is_empty() {
            return Err("disabled methods must read empty");
        }
        if reset_method_store(&d, b"no_such_method\n") != Err(PciOpError::Invalid) {
            return Err("unknown method accepted");
        }
        // A single probed method selects only it.
        let first: String = default.split([' ', '\n']).next().unwrap_or("").into();
        reset_method_store(&d, first.as_bytes()).map_err(|_| "select failed")?;
        if reset_method_show(&d) != alloc::format!("{first}\n") {
            return Err("selected method not shown");
        }
        reset_method_store(&d, b"default\n").map_err(|_| "default failed")?;
        if reset_method_show(&d) != default {
            return Err("default did not restore the probed list");
        }
        Ok(())
    })();
    let _ = reset_method_store(&d, b"default");
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/pci_sysfs", smoke_pci_reset_method_store);

fn smoke_pci_rom_enable_latch() -> TestResult {
    use crate::pci_rom::{rom_read, rom_size, rom_write};
    let Some(d) = crate::registry::devices()
        .into_iter()
        .find(|d| crate::pci_cfg::pcie_addr(d).is_some() && rom_size(d) != 0)
    else {
        return TestResult::Skip("no function with an expansion ROM");
    };
    let mut sig = [0u8; 2];
    let r = (|| {
        // `pci_read_rom`: reading needs a prior write enabling it.
        if rom_read(&d, 0, &mut sig) != Err(PciOpError::Invalid) {
            return Err("ROM readable before enabling");
        }
        rom_write(&d, 0, b"1\n");
        match rom_read(&d, 0, &mut sig) {
            Ok(2) if sig == [0x55, 0xaa] => {}
            Ok(_) => return Err("ROM image without the 55 AA signature"),
            Err(PciOpError::Io) => return Ok(false),
            Err(_) => return Err("enabled ROM read failed"),
        }
        // Exactly "0\n" at offset 0 disables it again.
        rom_write(&d, 0, b"0\n");
        if rom_read(&d, 0, &mut sig) != Err(PciOpError::Invalid) {
            return Err("\"0\\n\" did not disable the ROM");
        }
        Ok(true)
    })();
    rom_write(&d, 0, b"0\n");
    match r {
        Ok(true) => TestResult::Pass,
        Ok(false) => TestResult::Skip("ROM BAR could not be mapped"),
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/pci_sysfs", smoke_pci_rom_enable_latch);

fn smoke_pci_slots_and_iommu_groups() -> TestResult {
    let slots = crate::pci_slot::slots();
    let mut names: Vec<&str> = Vec::new();
    for s in &slots {
        if names.contains(&s.name.as_str()) {
            return TestResult::Fail("duplicate slot name");
        }
        names.push(&s.name);
        let a = s.address();
        // "%04x:%02x:%02x\n".
        if a.len() != 11 || !a.ends_with(":00\n") {
            return TestResult::Fail("slot address format");
        }
        if !s.max_bus_speed().ends_with('\n') || !s.cur_bus_speed().ends_with('\n') {
            return TestResult::Fail("slot speed format");
        }
    }
    let groups = crate::iommu_group::groups();
    if !crate::iommu_group::groups_active() {
        return if groups.is_empty() {
            TestResult::Pass
        } else {
            TestResult::Fail("groups without a translating IOMMU")
        };
    }
    let mut ids: Vec<u32> = Vec::new();
    for (id, members) in &groups {
        if ids.contains(id) || members.is_empty() {
            return TestResult::Fail("group ids must be unique and non-empty");
        }
        ids.push(*id);
        for m in members {
            if crate::iommu_group::group_id(m) != Some(*id) {
                return TestResult::Fail("member's group id disagrees");
            }
        }
        for line in crate::iommu_group::reserved_regions(members).lines() {
            let f: Vec<&str> = line.split(' ').collect();
            if f.len() != 3 || f[0].len() != 18 || f[1].len() != 18 || !f[0].starts_with("0x") {
                return TestResult::Fail("reserved_regions line format");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("bus/pci_sysfs", smoke_pci_slots_and_iommu_groups);
